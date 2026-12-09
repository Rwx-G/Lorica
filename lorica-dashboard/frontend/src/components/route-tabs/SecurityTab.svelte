<script lang="ts">
  import type { RouteFormState } from '../../lib/route-form';
  import { FORWARD_AUTH_TIMEOUT_MAX_MS, FORWARD_AUTH_VERDICT_CACHE_MAX_MS, ROUTE_DEFAULTS } from '../../lib/route-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import ChipListInput from '../ChipListInput.svelte';
  import {
    validateCidr,
    validateUrl,
    validateMtlsPemShape,
    validateMtlsOrganizationList,
  } from '../../lib/validators';

  import { api, type SecurityHeaderPreset, type BackendResponse } from '../../lib/api';

  interface Props {
    form: RouteFormState;
    importedFields?: Set<string>;
    customPresets?: SecurityHeaderPreset[];
    /**
     * The built-in preset names, as `GET /settings/schema` publishes
     * them; empty until that read lands.
     */
    builtinPresetNames?: string[];
    backends?: BackendResponse[];
    /**
     * The `mtls.ca_cert_pem` value loaded from the server for this
     * route, or an empty string when creating or when mTLS is off.
     * Used to surface a "requires restart" hint when the operator
     * edits the CA bundle at runtime - rustls ServerConfig is
     * immutable after the listener is built.
     */
    initialMtlsCaCertPem?: string;
  }

  let {
    form = $bindable(),
    importedFields,
    customPresets = [],
    builtinPresetNames = [],
    backends = [],
    initialMtlsCaCertPem = '',
  }: Props = $props();

  // True only when the operator is editing an already-configured
  // mtls route and changed the CA PEM bytes. Required + org
  // allowlist edits hot-reload, so they don't trigger this hint.
  let mtlsCaChangedFromInitial = $derived(
    initialMtlsCaCertPem.trim() !== '' &&
      form.mtls_ca_cert_pem.trim() !== initialMtlsCaCertPem.trim(),
  );

  function isModified(field: keyof RouteFormState): boolean {
    return ROUTE_DEFAULTS[field] !== form[field];
  }

  // The route's own preset stays selectable while the lists load, and
  // if it names a preset that no longer exists.
  let presetOptions = $derived.by((): { name: string; custom: boolean }[] => {
    const options = [
      ...builtinPresetNames.map((name) => ({ name, custom: false })),
      ...customPresets.map((p) => ({ name: p.name, custom: true })),
    ];
    if (form.security_headers && !options.some((o) => o.name === form.security_headers)) {
      options.unshift({ name: form.security_headers, custom: false });
    }
    return options;
  });

  function presetLabel(name: string): string {
    return name.charAt(0).toUpperCase() + name.slice(1);
  }

  // A username with neither a new password nor a stored one would not
  // be enforced; the API refuses it too.
  let basicAuthPasswordMissing = $derived(
    form.basic_auth_username.trim() !== '' && form.basic_auth_password === '' && !form.basic_auth_has_password,
  );

  function isImported(field: string): boolean {
    return importedFields?.has(field) ?? false;
  }

  // F-14 test/validate actions. Each action holds a small state
  // machine: idle -> running -> result (ok | error). The result is
  // displayed inline under the relevant field so the operator can
  // see the outcome without leaving the drawer.
  type ActionState =
    | { status: 'idle' }
    | { status: 'running' }
    | { status: 'ok'; summary: string }
    | { status: 'error'; message: string };

  let mtlsValidation: ActionState = $state({ status: 'idle' });
  // What the last validated bundle trusts beyond the certificates it
  // lists (a root, or a CA beside one it issued), as the API words it.
  let mtlsBundleWarnings: string[] = $state([]);
  let faTest: ActionState = $state({ status: 'idle' });

  // Blur-time validation for forward_auth_address so the operator
  // sees an "must start with http:// or https://" hint the moment
  // they leave the field instead of at save time.
  let forwardAuthUrlError = $state<string | null>(null);
  let forwardAuthTimeoutError = $state<string | null>(null);
  let mtlsPemError = $state<string | null>(null);
  let mtlsOrgsError = $state<string | null>(null);
  function checkForwardAuthUrl() {
    forwardAuthUrlError = validateUrl(form.forward_auth_address);
  }
  function checkForwardAuthTimeout() {
    const n = Number(form.forward_auth_timeout_ms);
    if (!Number.isInteger(n) || n < 1 || n > FORWARD_AUTH_TIMEOUT_MAX_MS) {
      forwardAuthTimeoutError = `must be an integer in 1..${FORWARD_AUTH_TIMEOUT_MAX_MS} (ms)`;
    } else {
      forwardAuthTimeoutError = null;
    }
  }
  function checkMtlsPem() {
    mtlsPemError = validateMtlsPemShape(form.mtls_ca_cert_pem);
  }
  function checkMtlsOrgs() {
    mtlsOrgsError = validateMtlsOrganizationList(form.mtls_allowed_organizations);
  }

  async function runMtlsValidate() {
    const pem = form.mtls_ca_cert_pem.trim();
    if (pem === '') {
      mtlsValidation = { status: 'error', message: 'Paste a PEM bundle first.' };
      return;
    }
    mtlsValidation = { status: 'running' };
    mtlsBundleWarnings = [];
    const res = await api.validateMtlsPem(pem);
    if (res.error) {
      mtlsValidation = { status: 'error', message: res.error.message };
    } else if (res.data) {
      mtlsBundleWarnings = res.data.warnings ?? [];
      const n = res.data.ca_count;
      const subj = res.data.subjects.slice(0, 5).join(' · ');
      const more = res.data.subjects.length > 5 ? ` (+${res.data.subjects.length - 5} more)` : '';
      mtlsValidation = {
        status: 'ok',
        summary: `${n} CA cert${n === 1 ? '' : 's'} parsed: ${subj}${more}`,
      };
    }
  }

  async function runForwardAuthTest() {
    const addr = form.forward_auth_address.trim();
    if (addr === '') {
      faTest = { status: 'error', message: 'Set the auth service URL first.' };
      return;
    }
    faTest = { status: 'running' };
    const res = await api.validateForwardAuth(addr, form.forward_auth_timeout_ms);
    if (res.error) {
      faTest = { status: 'error', message: res.error.message };
    } else if (res.data) {
      const hdrSummary = Object.entries(res.data.headers)
        .map(([k, v]) => `${k}: ${v.length > 40 ? v.slice(0, 40) + '…' : v}`)
        .join(' · ');
      faTest = {
        status: 'ok',
        summary: `${res.data.status} in ${res.data.elapsed_ms} ms${hdrSummary ? ` - ${hdrSummary}` : ''}`,
      };
    }
  }
</script>

<div class="tab-content security-tab-content">
  <!-- In-tab table of contents: the Security tab hosts 6 unrelated
       feature families. Anchor jumps let users go directly to the
       one they want to configure without scrolling the full form. -->
  <section id="sec-waf" class="subsection">
    <SubsectionHeader
      title="WAF (Web Application Firewall)"
      description="Inspects incoming request payloads against a rule set (SQL injection, XSS, path traversal, ...) and blocks or logs matches."
      accent="red"
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('waf_enabled')}>
        <label class="checkbox-item">
          <input type="checkbox" bind:checked={form.waf_enabled} />
          <span>Enable WAF</span>
        </label>
        {#if isImported('waf_enabled')}<span class="imported-badge">imported</span>{/if}
      </div>

      {#if form.waf_enabled}
        <div class="form-group" class:modified={isModified('waf_mode')}>
          <label for="waf-mode">WAF Mode</label>
          {#if isImported('waf_mode')}<span class="imported-badge">imported</span>{/if}
          <select id="waf-mode" bind:value={form.waf_mode}>
            <option value="detection">Detection (log only)</option>
            <option value="blocking">Blocking (reject 403)</option>
          </select>
          <span class="hint">Start in Detection for a few days, then flip to Blocking once the baseline is clean.</span>
        </div>
      {/if}
    </div>
  </section>

  <section id="sec-path-case" class="subsection">
    <SubsectionHeader
      title="Path matching"
      description="How this route's path prefix and path rules compare to a request path."
      accent="orange"
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('case_insensitive_paths')}>
        <label class="checkbox-item">
          <input type="checkbox" bind:checked={form.case_insensitive_paths} />
          <span>Backend treats paths case-insensitively</span>
        </label>
        {#if isImported('case_insensitive_paths')}<span class="imported-badge">imported</span>{/if}
        <span class="hint">
          Turn on when the backend serves <code>/Admin</code> and <code>/admin</code> as the same
          resource (IIS, a case-insensitive file system). The path prefix and the path rules then
          match in any case, so the controls on <code>/admin</code> also hold for
          <code>/ADMIN</code>. Leave off for a backend where case matters. The path sent to the
          backend is never changed.
        </span>
      </div>
    </div>
  </section>

  <section id="sec-preset" class="subsection">
    <SubsectionHeader
      title="Security headers preset"
      description="Ship standard security headers (HSTS, CSP, X-Frame-Options, Referrer-Policy, ...) in one click. Presets are managed in Settings; add custom ones there."
      accent="orange"
    />
    <div class="subsection-body">
      <div class="form-group" class:modified={isModified('security_headers')}>
        <label for="security-headers">Preset</label>
        {#if isImported('security_headers')}<span class="imported-badge">imported</span>{/if}
        <select id="security-headers" bind:value={form.security_headers}>
          {#each presetOptions as preset (preset.name)}
            <option value={preset.name}>{preset.custom ? `${preset.name} (custom)` : presetLabel(preset.name)}</option>
          {/each}
        </select>
        <span class="hint">
          Body size limit and rate limit are on the <strong>Protection</strong> tab.
        </span>
      </div>
    </div>
  </section>

  <section id="sec-ip-lists" class="subsection">
    <SubsectionHeader
      title="IP allow / deny"
      description="Per-route IP access control. A client must be in the allowlist (when it has entries) and not in the denylist: an address in both is denied. For network-level pre-TLS filtering, see Settings > Network > connection_deny_cidrs."
      accent="purple"
    />
    <div class="subsection-body">
      <div class="form-row">
        <div class="form-group" class:modified={isModified('ip_allowlist')}>
          <label for="ip-allow">IP allowlist</label>
          {#if isImported('ip_allowlist')}<span class="imported-badge">imported</span>{/if}
          <ChipListInput
            id="ip-allow"
            bind:value={form.ip_allowlist}
            separator="lines"
            validator={validateCidr}
            placeholder="192.168.1.0/24"
            ariaLabel="IP allowlist"
          />
          <span class="hint">CIDR or bare IP. Empty = accept all then apply denylist.</span>
        </div>
        <div class="form-group" class:modified={isModified('ip_denylist')}>
          <label for="ip-deny">IP denylist</label>
          {#if isImported('ip_denylist')}<span class="imported-badge">imported</span>{/if}
          <ChipListInput
            id="ip-deny"
            bind:value={form.ip_denylist}
            separator="lines"
            validator={validateCidr}
            placeholder="203.0.113.0/24"
            ariaLabel="IP denylist"
          />
          <span class="hint">CIDR or bare IP. Checked after the allowlist, and wins over it.</span>
        </div>
      </div>
    </div>
  </section>

  <section id="sec-basic-auth" class="subsection">
    <SubsectionHeader
      title="Basic auth"
      description="HTTP Basic Auth credential gate. Useful for staging or internal tools. Password hashed with Argon2id before storage."
      accent="cyan"
    />
    <div class="subsection-body">
      <div class="form-row">
        <div class="form-group" class:modified={isModified('basic_auth_username')}>
          <label for="basic-auth-user">Username</label>
          <input id="basic-auth-user" type="text" bind:value={form.basic_auth_username} placeholder="Leave empty to disable" />
          <span class="hint">Nginx: <code>auth_basic</code> | Traefik: BasicAuth middleware.</span>
        </div>
        <div class="form-group" class:modified={isModified('basic_auth_password')}>
          <label for="basic-auth-pass">Password</label>
          <input id="basic-auth-pass" type="password" bind:value={form.basic_auth_password} placeholder={form.basic_auth_has_password ? '(unchanged)' : 'Required with a username'} />
          {#if basicAuthPasswordMissing}<span class="field-error" role="alert">A username needs a password; clear the username to turn Basic auth off.</span>{/if}
          <span class="hint">Send a new value to change it. Stored as Argon2id hash.</span>
        </div>
      </div>
    </div>
  </section>

  <section id="sec-forward-auth" class="subsection">
    <SubsectionHeader
      title="Forward authentication"
      description="Before proxying to the upstream, issue a GET sub-request to an external auth service (Authelia, Authentik, Keycloak, oauth2-proxy). 2xx = allow, 401/403/3xx = forwarded verbatim (login redirect works)."
      accent="teal"
    />
    <div class="subsection-body">

  <div class="form-group" class:modified={form.forward_auth_address !== ''}>
    <label for="fa-address">Auth service URL</label>
    <input
      id="fa-address"
      type="text"
      bind:value={form.forward_auth_address}
      placeholder="http://authelia.internal:9091/api/verify"
      onblur={checkForwardAuthUrl} oninput={checkForwardAuthUrl}
      class:invalid={forwardAuthUrlError !== null}
    />
    <span class="hint">Empty = feature disabled. Must be an absolute http(s):// URL.</span>
    {#if forwardAuthUrlError}
      <span class="field-error" role="alert">{forwardAuthUrlError}</span>
    {/if}
    <div class="inline-action">
      <button
        type="button"
        class="btn-inline-action"
        onclick={runForwardAuthTest}
        disabled={form.forward_auth_address.trim() === '' || faTest.status === 'running'}
      >
        {faTest.status === 'running' ? 'Testing…' : 'Test connection'}
      </button>
      {#if faTest.status === 'ok'}
        <span class="action-result ok">OK · {faTest.summary}</span>
      {:else if faTest.status === 'error'}
        <span class="action-result err">{faTest.message}</span>
      {/if}
    </div>
  </div>

  <div class="form-row">
    <div class="form-group" class:modified={form.forward_auth_timeout_ms !== 5000}>
      <label for="fa-timeout">Timeout (ms)</label>
      <input
        id="fa-timeout"
        type="number"
        min="1"
        max={FORWARD_AUTH_TIMEOUT_MAX_MS}
        bind:value={form.forward_auth_timeout_ms}
        disabled={!form.forward_auth_address}
        title={!form.forward_auth_address ? 'Set an auth service URL above to enable this option' : ''}
        onblur={checkForwardAuthTimeout} oninput={checkForwardAuthTimeout}
      />
      {#if forwardAuthTimeoutError}<span class="field-error" role="alert">{forwardAuthTimeoutError}</span>{/if}
      <span class="hint">Per-request total timeout. 1..{FORWARD_AUTH_TIMEOUT_MAX_MS} ms. Default 5000.</span>
    </div>
    <div class="form-group" class:modified={form.forward_auth_response_headers !== ''}>
      <label for="fa-response-headers">Response headers to inject</label>
      <input
        id="fa-response-headers"
        type="text"
        bind:value={form.forward_auth_response_headers}
        placeholder="Remote-User, Remote-Groups, Remote-Email"
        disabled={!form.forward_auth_address}
        title={!form.forward_auth_address ? 'Set an auth service URL above to enable this option' : ''}
      />
      <span class="hint">Comma / newline-separated. Copied from auth response to upstream on 2xx only.</span>
    </div>
  </div>

  <div class="form-group" class:modified={form.forward_auth_verdict_cache_ttl_ms !== 0}>
    <label for="fa-verdict-cache">Cache allow verdicts (ms)</label>
    <input
      id="fa-verdict-cache"
      type="number"
      min="0"
      max={FORWARD_AUTH_VERDICT_CACHE_MAX_MS}
      bind:value={form.forward_auth_verdict_cache_ttl_ms}
      disabled={!form.forward_auth_address}
      title={!form.forward_auth_address ? 'Set an auth service URL above to enable this option' : ''}
    />
    <span class="hint">
      How long an allow answer is reused for the same session cookie before
      the auth service is asked again; a request without a cookie is always
      asked. 0 = ask on every request (default). At most
      {FORWARD_AUTH_VERDICT_CACHE_MAX_MS} ms; a session revoked at the auth
      service stays admitted until its cached verdict expires.
    </span>
  </div>

    </div>
  </section>

  <section id="sec-mtls" class="subsection">
    <SubsectionHeader
      title="mTLS client verification"
      description="Require clients to present an X.509 certificate issued by this route's CA bundle. Each route checks the presented chain against its own bundle; required toggle + optional O= allowlist, all applied on save. A CA that no route trusted when Lorica started is refused at the handshake until a restart."
      accent="slate"
    />
    <div class="subsection-body">

  <div class="form-group" class:modified={form.mtls_ca_cert_pem !== ''}>
    <label for="mtls-ca">Client CA bundle (PEM)</label>
    <textarea
      id="mtls-ca"
      rows="6"
      bind:value={form.mtls_ca_cert_pem}
      placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
      onblur={checkMtlsPem} oninput={checkMtlsPem}
    ></textarea>
    {#if mtlsPemError}<span class="field-error" role="alert">{mtlsPemError}</span>{/if}
    <span class="hint">
      One or more <code>-----BEGIN CERTIFICATE-----</code> blocks. Empty = feature
      disabled. Max 1 MiB. Every certificate pasted here is trusted on its
      own: paste the issuing CAs this route accepts, not their root, since
      a root trusts every CA it signed.
    </span>
    <div class="inline-action">
      <button
        type="button"
        class="btn-inline-action"
        onclick={runMtlsValidate}
        disabled={form.mtls_ca_cert_pem.trim() === '' || mtlsValidation.status === 'running'}
      >
        {mtlsValidation.status === 'running' ? 'Validating…' : 'Validate PEM'}
      </button>
      {#if mtlsValidation.status === 'ok'}
        <span class="action-result ok">{mtlsValidation.summary}</span>
      {:else if mtlsValidation.status === 'error'}
        <span class="action-result err">{mtlsValidation.message}</span>
      {/if}
    </div>
    {#if mtlsValidation.status === 'ok' && mtlsBundleWarnings.length > 0}
      <div class="warn-banner" role="status" aria-live="polite" data-testid="mtls-bundle-warnings">
        <strong>This bundle trusts more than the CAs it lists.</strong>
        <ul class="restart-hints">
          {#each mtlsBundleWarnings as warning (warning)}
            <li>{warning}</li>
          {/each}
        </ul>
        The bundle is accepted as it is.
      </div>
    {/if}
    {#if mtlsCaChangedFromInitial}
      <div class="warn-banner" role="status" aria-live="polite">
        <strong>Restart may be required.</strong> This route checks
        client certificates against the new bundle as soon as you save.
        The TLS listener, which decides which certificates a client may
        present at all, keeps the bundles it started with (rustls
        <code>ServerConfig</code> is immutable): a certificate from a CA
        that no route trusted at startup is refused at the handshake
        until Lorica is restarted.
        <ul class="restart-hints">
          <li>systemd: <code>sudo systemctl restart lorica</code></li>
          <li>Docker: <code>docker restart &lt;container&gt;</code></li>
          <li>Kubernetes: <code>kubectl rollout restart deployment/lorica</code></li>
          <li>Foreground process: stop with Ctrl+C and relaunch</li>
        </ul>
        Toggling <em>Required</em> and editing <em>Allowed
        organizations</em> hot-reload normally without a restart.
      </div>
    {/if}
  </div>

  <div class="form-row">
    <div class="form-group" class:modified={form.mtls_required}>
      <label class="checkbox-item" for="mtls-required">
        <input
          id="mtls-required"
          type="checkbox"
          bind:checked={form.mtls_required}
          disabled={form.mtls_ca_cert_pem.trim() === ''}
          title={form.mtls_ca_cert_pem.trim() === '' ? 'Paste a client CA bundle above to enable this option' : ''}
        />
        <span>Required (reject if no client cert)</span>
      </label>
      <span class="hint">
        On &rarr; no cert presented returns 496, a cert this route's CA
        did not issue returns 495. Off &rarr; opportunistic (no cert, or
        a cert from another CA, passes through as anonymous; a cert from
        this route's CA must still pass the allowlist if one is
        configured).
      </span>
    </div>
    <div class="form-group" class:modified={form.mtls_allowed_organizations !== ''}>
      <label for="mtls-orgs">Allowed organizations</label>
      <input
        id="mtls-orgs"
        type="text"
        bind:value={form.mtls_allowed_organizations}
        placeholder="Acme Corp, Beta Inc"
        disabled={form.mtls_ca_cert_pem.trim() === ''}
        title={form.mtls_ca_cert_pem.trim() === '' ? 'Paste a client CA bundle above to enable this option' : ''}
        onblur={checkMtlsOrgs} oninput={checkMtlsOrgs}
      />
      {#if mtlsOrgsError}<span class="field-error" role="alert">{mtlsOrgsError}</span>{/if}
      <span class="hint">
        Comma or newline-separated exact matches against each
        <code>O=</code> value of the cert subject, checked once the cert
        chains to this route's bundle. Empty = accept any cert that does.
        With <em>Required</em> off, it restricts only clients that present
        a certificate from this bundle.
      </span>
    </div>
  </div>
    </div>
  </section>
</div>

<style>
  .tab-content { display: flex; flex-direction: column; gap: 1.25rem; }

  /* Subsection shell + body, same pattern as Routing / Transform /
     Protection. Each subsection is a card with a SubsectionHeader
     (coloured top-border + tinted background) and a form body
     below. */
  .subsection {
    display: flex;
    flex-direction: column;
    border-radius: 0.5rem;
    overflow: hidden;
  }

  .subsection-body {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-top: none;
    border-radius: 0 0 0.5rem 0.5rem;
    padding: 1rem 1rem 0.5rem;
  }

  .form-group { margin-bottom: 1rem; }
  .form-group:last-child { margin-bottom: 0.5rem; }
  .form-group.modified { border-left: 3px solid var(--color-primary); padding-left: 0.75rem; }

  .form-group label {
    display: block;
    font-size: 0.8125rem;
    font-weight: 500;
    color: var(--color-text-muted);
    margin-bottom: 0.375rem;
  }
  /* Disabled inputs: explicit token colors rather than opacity so
     the resulting text still meets WCAG 4.5:1 on both light and
     dark themes. Opacity:0.5 on already-muted text falls below AA. */
  .form-group input:disabled,
  .form-group textarea:disabled {
    background: var(--color-bg-disabled, rgba(127, 127, 127, 0.08));
    color: var(--color-text-muted);
    cursor: not-allowed;
    border-color: var(--color-border);
  }
  /* Keep the checkbox-item label muted but not invisible when the
     parent feature is off; the label text is still readable. */
  .form-group input[type="checkbox"]:disabled + span { color: var(--color-text-muted); }

  .checkbox-item { display: flex; align-items: center; gap: 0.5rem; font-size: 0.8125rem; cursor: pointer; padding: 0.25rem 0; }
  .checkbox-item input[type="checkbox"] { accent-color: var(--color-primary); }
  code { font-family: ui-monospace, monospace; font-size: 0.75rem; background: var(--color-bg-input); padding: 0.05rem 0.25rem; border-radius: 0.25rem; }

  .form-group select,
  .form-group input[type="number"],
  .form-group input[type="text"],
  .form-group input[type="password"] {
    width: 100%;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: 0.875rem;
  }

  .form-group select:focus,
  .form-group input:focus { outline: none; border-color: var(--color-primary); }

  .form-group input.invalid {
    border-color: var(--color-red, #ef4444);
    background: rgba(239, 68, 68, 0.05);
  }

  .field-error {
    display: block;
    margin-top: 0.25rem;
    font-size: 0.6875rem;
    color: var(--color-red, #ef4444);
  }

  .form-group textarea {
    width: 100%;
    padding: 0.5rem 0.75rem;
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    background: var(--color-bg-input);
    color: var(--color-text);
    font-size: 0.875rem;
    font-family: var(--mono);
    resize: vertical;
  }

  .form-group textarea:focus { outline: none; border-color: var(--color-primary); }

  .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }

  .hint { font-weight: 400; color: var(--color-text-muted); font-size: 0.75rem; }

  /* Inline action row: small button + trailing result badge, used
     by the Test connection / Validate PEM affordances. Kept low-key
     visually so it doesn't compete with primary form controls. */
  .inline-action { margin-top: 0.375rem; display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
  .btn-inline-action {
    padding: 0.25rem 0.625rem;
    font-size: 0.75rem;
    font-weight: 500;
    color: var(--color-primary);
    background: transparent;
    border: 1px solid var(--color-primary);
    border-radius: 0.25rem;
    cursor: pointer;
  }
  .btn-inline-action:hover:not(:disabled) { background: rgba(59, 130, 246, 0.08); }
  .btn-inline-action:disabled { opacity: 0.5; cursor: not-allowed; }
  .action-result {
    font-size: 0.75rem;
    padding: 0.125rem 0.5rem;
    border-radius: 0.25rem;
  }
  .action-result.ok {
    background: rgba(22, 163, 74, 0.12);
    color: #16a34a;
    border: 1px solid rgba(22, 163, 74, 0.3);
  }
  .action-result.err {
    background: rgba(220, 38, 38, 0.12);
    color: #dc2626;
    border: 1px solid rgba(220, 38, 38, 0.3);
  }

  .warn-banner {
    margin-top: 0.5rem;
    padding: 0.5rem 0.75rem;
    border: 1px solid rgba(234, 179, 8, 0.4);
    background: rgba(234, 179, 8, 0.08);
    border-radius: 4px;
    font-size: 0.75rem;
    line-height: 1.4;
    color: var(--color-text);
  }
  .warn-banner code { background: rgba(0,0,0,0.08); padding: 0 0.25rem; border-radius: 2px; }
  .restart-hints { margin: 0.5rem 0; padding-left: 1.25rem; list-style: disc; }
  .restart-hints li { margin: 0.125rem 0; }

  .imported-badge {
    display: inline-block;
    padding: 0.0625rem 0.375rem;
    border-radius: 9999px;
    font-size: 0.625rem;
    font-weight: 600;
    text-transform: uppercase;
    background: rgba(59, 130, 246, 0.15);
    color: var(--color-primary-text);
    margin-left: 0.375rem;
    vertical-align: middle;
  }
</style>
