<script module lang="ts">
  import type { ProxyProtocolMode } from '../../lib/api';
  import { listEntries } from '../../lib/settings-form';
  import { validateCidr } from '../../lib/validators';

  /** The form's three PROXY protocol fields; the list is one entry per line. */
  export interface ProxyProtocolForm {
    proxy_protocol_http: ProxyProtocolMode;
    proxy_protocol_https: ProxyProtocolMode;
    proxy_protocol_trusted_cidrs: string;
  }

  /**
   * The server's PROXY protocol rules (`validate_proxy_protocol` in
   * `lorica-config`), mirrored so the form says what the save would be
   * refused for; the server stays the authority. Every entry parses, no
   * entry is a `/0` (trusting every address to name its own client is no
   * trust check at all), and a listener mode other than off needs a
   * trusted entry, or no peer could ever send a header.
   */
  export function proxyProtocolError(form: ProxyProtocolForm): string | null {
    const entries = listEntries(form.proxy_protocol_trusted_cidrs);
    for (const { line, value } of entries) {
      const invalid = validateCidr(value);
      if (invalid) return `line ${line} (${value}): ${invalid}`;
      if (/\/0+$/.test(value)) {
        return `line ${line} (${value}) trusts every address to name its own client; list the load balancers that send the header`;
      }
    }
    if (entries.length > 0) return null;
    const modes: [string, ProxyProtocolMode][] = [
      ['HTTP', form.proxy_protocol_http],
      ['HTTPS', form.proxy_protocol_https],
    ];
    for (const [listener, mode] of modes) {
      if (mode !== 'off') {
        return `the ${listener} listener is ${mode} but no peer is trusted: no peer could send a PROXY header; list the load balancers first, or set it to off`;
      }
    }
    return null;
  }
</script>

<script lang="ts">
  import { integerInRange, settingsBound, settingsNumberDefault } from '../../lib/validators';
  import { cidrListError } from '../../lib/settings-form';
  import type { SettingsFieldBounds } from '../../lib/api';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';

  interface NetworkFormShape extends ProxyProtocolForm {
    trusted_proxies: string;
    connection_deny_cidrs: string;
    connection_allow_cidrs: string;
    automation_allowed_cidrs: string;
    geoip_db_path: string;
    geoip_auto_update_enabled: boolean;
    asn_db_path: string;
    asn_auto_update_enabled: boolean;
    // Defense-in-depth data-plane bounds (Story 8.9).
    // connection_limits_per_ip is a free-form text field so an
    // empty input means "no cap" (sent as 0, which the server stores
    // as no cap).
    audit_log_retention_days: number;
    connection_limits_per_ip: string;
    bot_stash_max_entries: number;
    bot_stash_per_prefix_max: number;
    mirror_max_concurrent_per_route: number;
    mirror_max_concurrent_global: number;
  }

  interface Props {
    settingsForm: NetworkFormShape;
    /**
     * Server-authoritative field bounds and defaults (Story 8.10 AC #7).
     * Empty if the schema could not be read: the inputs then hold no
     * range of their own and the server's answer names it.
     */
    schema: SettingsFieldBounds;
    expanded: boolean;
    toggleSection: () => void;
    onSave: () => void | Promise<void>;
    settingsSaving: boolean;
    settingsError: string;
    /** Whether this section holds a change the page has not saved. */
    dirty: boolean;
  }

  let {
    settingsForm = $bindable(),
    schema,
    expanded,
    toggleSection,
    onSave,
    settingsSaving,
    settingsError,
    dirty,
  }: Props = $props();

  // Derived rather than set on blur: a value the form holds is judged
  // whatever put it there, and a section with an error cannot save.
  const trustedProxiesErr = $derived(cidrListError(settingsForm.trusted_proxies));
  const denyCidrsErr = $derived(cidrListError(settingsForm.connection_deny_cidrs));
  const allowCidrsErr = $derived(cidrListError(settingsForm.connection_allow_cidrs));
  const automationCidrsErr = $derived(cidrListError(settingsForm.automation_allowed_cidrs));
  // Derived rather than checked on an event: the rule spans three
  // fields, and a mode switched on is as much a cause as a list emptied.
  // The stored values passed the same rule server-side, so a freshly
  // loaded form shows nothing.
  const proxyProtocolErr = $derived(proxyProtocolError(settingsForm));

  // Defense-in-depth numeric bounds (Story 8.9). Empty is treated
  // as "unset"; the connection limit and the audit retention accept 0
  // as "no cap" and "keep forever".
  const c = $derived({
    auditRetention: settingsBound(schema, 'audit_log_retention_days'),
    connLimit: settingsBound(schema, 'connection_limits_per_ip'),
    botStashMax: settingsBound(schema, 'bot_stash_max_entries'),
    botStashPrefix: settingsBound(schema, 'bot_stash_per_prefix_max'),
    mirrorRoute: settingsBound(schema, 'mirror_max_concurrent_per_route'),
    mirrorGlobal: settingsBound(schema, 'mirror_max_concurrent_global'),
  });

  // The defaults the hints state, as the schema publishes them.
  const d = $derived({
    auditRetention: settingsNumberDefault(schema, 'audit_log_retention_days'),
    botStashMax: settingsNumberDefault(schema, 'bot_stash_max_entries'),
    botStashPrefix: settingsNumberDefault(schema, 'bot_stash_per_prefix_max'),
    mirrorRoute: settingsNumberDefault(schema, 'mirror_max_concurrent_per_route'),
    mirrorGlobal: settingsNumberDefault(schema, 'mirror_max_concurrent_global'),
  });
  const auditRetentionErr = $derived(integerInRange(settingsForm.audit_log_retention_days, c.auditRetention));
  const connLimitErr = $derived(integerInRange(settingsForm.connection_limits_per_ip, c.connLimit));
  const botStashMaxErr = $derived(integerInRange(settingsForm.bot_stash_max_entries, c.botStashMax));
  const botStashPrefixErr = $derived(integerInRange(settingsForm.bot_stash_per_prefix_max, c.botStashPrefix));
  const mirrorRouteErr = $derived(integerInRange(settingsForm.mirror_max_concurrent_per_route, c.mirrorRoute));
  const mirrorGlobalErr = $derived(integerInRange(settingsForm.mirror_max_concurrent_global, c.mirrorGlobal));

  const hasFieldError = $derived(
    [
      trustedProxiesErr, denyCidrsErr, allowCidrsErr, automationCidrsErr, proxyProtocolErr,
      auditRetentionErr, connLimitErr, botStashMaxErr, botStashPrefixErr, mirrorRouteErr, mirrorGlobalErr,
    ].some((err) => err !== null),
  );
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Network</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      {#if $settingsReadOnlyReason}
        <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
      {/if}
      <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
        <legend class="sr-only">Network</legend>
      <p class="settings-hint">
        Network-level request filtering and IP intelligence databases.
        Trusted-proxy / allow / deny rules gate connections at accept time.
        GeoIP and ASN databases enrich the request with country and ASN
        metadata for per-route allow / deny rules and bot-protection bypass
        rules. All settings hot-reload on save.
      </p>

      <h3 class="settings-subheading">Proxy trust &amp; connection filter</h3>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="trusted-proxies">Trusted proxies (CIDR)</label>
          <ScopeBadge field="trusted_proxies" />
        </div>
        <textarea
          id="trusted-proxies"
          rows="4"
          bind:value={settingsForm.trusted_proxies}
          placeholder="192.168.0.0/16&#10;10.0.0.0/8&#10;172.16.0.0/12"
        ></textarea>
        {#if trustedProxiesErr}<span class="field-error" role="alert">{trustedProxiesErr}</span>{/if}
        <span class="hint">
          One CIDR range or IP per line. X-Forwarded-For is only trusted from
          these addresses, and read from the right: the client is the
          rightmost address in it that is not one of them (the leftmost one
          when all are). An entry that is not an IP stops the reading at the
          proxy that wrote it. X-Forwarded-Proto is also only trusted from
          these addresses: list a proxy that terminates TLS here, or
          Force HTTPS redirects its requests in a loop. Empty = trust
          neither header (direct client IP always used).
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="conn-deny">Connection deny CIDRs</label>
          <ScopeBadge field="connection_deny_cidrs" />
        </div>
        <textarea
          id="conn-deny"
          rows="3"
          bind:value={settingsForm.connection_deny_cidrs}
          placeholder="198.51.100.0/24&#10;2001:db8::/32"
        ></textarea>
        {#if denyCidrsErr}<span class="field-error" role="alert">{denyCidrsErr}</span>{/if}
        <span class="hint">
          One IP or CIDR per line. Matching connections are dropped at TCP
          accept, before TLS handshake. Evaluated after the allow list; deny
          always wins.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="conn-allow">Connection allow CIDRs</label>
          <ScopeBadge field="connection_allow_cidrs" />
        </div>
        <textarea
          id="conn-allow"
          rows="3"
          bind:value={settingsForm.connection_allow_cidrs}
          placeholder="10.0.0.0/8&#10;192.168.0.0/16"
        ></textarea>
        {#if allowCidrsErr}<span class="field-error" role="alert">{allowCidrsErr}</span>{/if}
        <span class="hint">
          One IP or CIDR per line. Leave empty for default-allow. When
          non-empty, switches the pre-filter to default-deny: only listed IPs
          are accepted.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="automation-allowed">Automation listener allowed CIDRs</label>
          <ScopeBadge field="automation_allowed_cidrs" />
        </div>
        <textarea
          id="automation-allowed"
          rows="3"
          bind:value={settingsForm.automation_allowed_cidrs}
          placeholder="10.0.0.0/8&#10;192.0.2.10"
        ></textarea>
        {#if automationCidrsErr}<span class="field-error" role="alert">{automationCidrsErr}</span>{/if}
        <span class="hint">
          One IP or CIDR per line. Source networks allowed to reach the
          automation API listener. Always default-deny: the listener does not
          open at all while this is empty. Matching happens on the connection,
          at TCP accept, before the TLS handshake, so a source outside the list
          never reaches the bearer check.
        </span>
      </div>

      <h3 class="settings-subheading">PROXY protocol</h3>
      <p class="settings-hint">
        Take the client address from a PROXY protocol header (v1 or v2) that a
        layer-4 load balancer in front of this node sends ahead of each
        connection. Node-local: never replicated, so each node is set on its
        own (a follower before it enrolls, or inside a break-glass window).
        Changes apply to connections accepted after the save.
      </p>
      <p class="settings-hint">
        Not the same as Trusted Proxies above: those are HTTP proxies whose
        <code>X-Forwarded-For</code> is believed. Use PROXY protocol when the
        balancer passes TCP through (TLS included) and cannot add a header;
        a connection whose address came from a PROXY header never has its
        <code>X-Forwarded-For</code> read.
      </p>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="proxy-protocol-http">HTTP listener</label>
          <ScopeBadge field="proxy_protocol_http" />
        </div>
        <select id="proxy-protocol-http" bind:value={settingsForm.proxy_protocol_http}>
          <option value="off">off</option>
          <option value="required">required</option>
          <option value="optional">optional</option>
        </select>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="proxy-protocol-https">HTTPS listener</label>
          <ScopeBadge field="proxy_protocol_https" />
        </div>
        <select id="proxy-protocol-https" bind:value={settingsForm.proxy_protocol_https}>
          <option value="off">off</option>
          <option value="required">required</option>
          <option value="optional">optional</option>
        </select>
        <span class="hint">
          <code>required</code>: a trusted peer must send a header, or its
          connection is closed. <code>optional</code>: a trusted peer that
          sends none (a load balancer health check) is served on its own
          address. A peer outside the list below is always a direct client,
          and a header from it closes the connection.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="proxy-protocol-cidrs">PROXY protocol trusted peers (CIDR)</label>
          <ScopeBadge field="proxy_protocol_trusted_cidrs" />
        </div>
        <textarea
          id="proxy-protocol-cidrs"
          rows="3"
          bind:value={settingsForm.proxy_protocol_trusted_cidrs}
          placeholder="10.0.0.0/24&#10;192.0.2.10"
        ></textarea>
        {#if proxyProtocolErr}<span class="field-error" role="alert">{proxyProtocolErr}</span>{/if}
        <span class="hint">
          One IP or CIDR per line: the load balancers that send the header.
          A <code>/0</code> is refused, and so is an empty list while either
          listener is not off.
        </span>
      </div>

      <h3 class="settings-subheading">GeoIP (country database)</h3>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="geoip-db-path">GeoIP database path</label>
          <ScopeBadge field="geoip_db_path" />
        </div>
        <input
          id="geoip-db-path"
          type="text"
          bind:value={settingsForm.geoip_db_path}
          placeholder="/var/lib/lorica/dbip-country-lite.mmdb"
          autocomplete="off"
        />
        <span class="hint">
          Absolute path to a <code>.mmdb</code> country database. Default
          source is DB-IP Lite Country (CC-BY 4.0, monthly refresh, no account).
          Hot-reloaded on save.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label class="settings-toggle" for="geoip-auto-update">
            <input
              id="geoip-auto-update"
              type="checkbox"
              bind:checked={settingsForm.geoip_auto_update_enabled}
            />
            Auto-update weekly
          </label>
          <ScopeBadge field="geoip_auto_update_enabled" />
        </div>
        <span class="hint">
          Downloads the current month's DB-IP Lite weekly, validates via a
          sanity probe, and atomic-renames onto <code>geoip_db_path</code>.
          Opt in after reading the CC-BY 4.0 attribution note in
          <code>NOTICE</code>.
        </span>
      </div>

      <h3 class="settings-subheading">ASN database</h3>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="asn-db-path">ASN database path</label>
          <ScopeBadge field="asn_db_path" />
        </div>
        <input
          id="asn-db-path"
          type="text"
          bind:value={settingsForm.asn_db_path}
          placeholder="/var/lib/lorica/dbip-asn-lite.mmdb"
          autocomplete="off"
        />
        <span class="hint">
          Absolute path to a <code>.mmdb</code> ASN database. DB-IP ASN Lite
          (CC-BY 4.0) is the free default source. Required for the
          <code>bypass.asns</code> category on the bot-protection filter; an
          unset path makes that bypass a silent no-op.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label class="settings-toggle" for="asn-auto-update">
            <input
              id="asn-auto-update"
              type="checkbox"
              bind:checked={settingsForm.asn_auto_update_enabled}
            />
            Auto-update weekly
          </label>
          <ScopeBadge field="asn_auto_update_enabled" />
        </div>
        <span class="hint">
          Downloads the current month's DB-IP ASN Lite weekly, validates via a
          sanity probe, and atomic-renames onto <code>asn_db_path</code>.
          Opt in after reading the CC-BY 4.0 attribution note in
          <code>NOTICE</code>.
        </span>
      </div>

      <h3 class="settings-subheading">Defense in depth</h3>
      <p class="settings-hint">
        Data-plane hardening bounds. Caps on connection fan-out,
        bot-challenge memory, request-mirroring concurrency, and
        audit-log retention. All hot-reload on save; the audit retention
        is applied by the hourly purge.
      </p>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="audit-retention">Audit log retention (days)</label>
          <ScopeBadge field="audit_log_retention_days" />
        </div>
        <input
          id="audit-retention"
          type="number"
          min={c.auditRetention.min}
          max={c.auditRetention.max}
          bind:value={settingsForm.audit_log_retention_days}
        />
        {#if auditRetentionErr}<span class="field-error" role="alert">{auditRetentionErr}</span>{/if}
        <span class="hint">Operator audit records older than this are purged by an hourly sweep, so a lower value takes effect within the hour, not on save. 0 = kept forever.{#if d.auditRetention !== null} Default {d.auditRetention}.{/if}</span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="conn-limit-per-ip">Connection limit per IP</label>
          <ScopeBadge field="connection_limits_per_ip" />
        </div>
        <input
          id="conn-limit-per-ip"
          type="text"
          inputmode="numeric"
          bind:value={settingsForm.connection_limits_per_ip}
          placeholder="(no cap)"
          autocomplete="off"
        />
        {#if connLimitErr}<span class="field-error" role="alert">{connLimitErr}</span>{/if}
        <span class="hint">
          Max simultaneous connections from a single client IP,
          dropped at accept time above the cap. Empty or 0 = no cap.
          Counted per worker process: with N workers a client can hold
          up to N times this value. Stream listeners do not use this
          limit; each stream has its own per-node caps.
        </span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="bot-stash-max">Bot challenge stash - max entries</label>
          <ScopeBadge field="bot_stash_max_entries" />
        </div>
        <input
          id="bot-stash-max"
          type="number"
          min={c.botStashMax.min}
          max={c.botStashMax.max}
          bind:value={settingsForm.bot_stash_max_entries}
        />
        {#if botStashMaxErr}<span class="field-error" role="alert">{botStashMaxErr}</span>{/if}
        <span class="hint">Global cap on stored bot-protection challenge entries.{#if d.botStashMax !== null} Default {d.botStashMax}.{/if}</span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="bot-stash-prefix">Bot challenge stash - per-prefix max</label>
          <ScopeBadge field="bot_stash_per_prefix_max" />
        </div>
        <input
          id="bot-stash-prefix"
          type="number"
          min={c.botStashPrefix.min}
          max={c.botStashPrefix.max}
          bind:value={settingsForm.bot_stash_per_prefix_max}
        />
        {#if botStashPrefixErr}<span class="field-error" role="alert">{botStashPrefixErr}</span>{/if}
        <span class="hint">Per source-prefix cap on bot-protection challenge entries.{#if d.botStashPrefix !== null} Default {d.botStashPrefix}.{/if}</span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="mirror-per-route">Mirror concurrency - per route</label>
          <ScopeBadge field="mirror_max_concurrent_per_route" />
        </div>
        <input
          id="mirror-per-route"
          type="number"
          min={c.mirrorRoute.min}
          max={c.mirrorRoute.max}
          bind:value={settingsForm.mirror_max_concurrent_per_route}
        />
        {#if mirrorRouteErr}<span class="field-error" role="alert">{mirrorRouteErr}</span>{/if}
        <span class="hint">Cap on in-flight mirrored requests per route.{#if d.mirrorRoute !== null} Default {d.mirrorRoute}.{/if}</span>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="mirror-global">Mirror concurrency - global</label>
          <ScopeBadge field="mirror_max_concurrent_global" />
        </div>
        <input
          id="mirror-global"
          type="number"
          min={c.mirrorGlobal.min}
          max={c.mirrorGlobal.max}
          bind:value={settingsForm.mirror_max_concurrent_global}
        />
        {#if mirrorGlobalErr}<span class="field-error" role="alert">{mirrorGlobalErr}</span>{/if}
        <span class="hint">Global cap on in-flight mirrored requests.{#if d.mirrorGlobal !== null} Default {d.mirrorGlobal}.{/if}</span>
      </div>

      </fieldset>

      <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={hasFieldError} {onSave} />
    </div>
  {/if}
</section>
