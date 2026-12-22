<script lang="ts">
  import type { SettingsFieldBounds } from '../../lib/api';
  import { cidrListError } from '../../lib/settings-form';
  import {
    integerInRange,
    settingsBooleanDefault,
    settingsBound,
    settingsNumberDefault,
    validateAbsolutePath,
    type SettingsBound,
  } from '../../lib/validators';
  import { formatByteLimit } from '../../lib/format';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import { HEALTH_PROBE_MIN_INTERVAL_S } from '../../lib/health-probe';
  import ScopeBadge from '../settings/ScopeBadge.svelte';

  interface SettingsFormShape {
    management_port: number;
    log_level: string;
    default_health_check_interval_s: number;
    health_max_concurrent_probes: number;
    cert_warning_days: number;
    cert_critical_days: number;
    max_global_connections: number;
    flood_threshold_rps: number;
    flood_strict_rps: number;
    header_timeout_s: number;
    downstream_idle_timeout_s: number;
    worker_drain_timeout_s: number;
    stream_listen_socket_cap: number;
    stream_transfer_on_upgrade: boolean;
    stream_transfer_timeout_ms: number;
    waf_ban_threshold: number;
    waf_ban_duration_s: number;
    waf_body_scan_max_inflight_bytes: number;
    access_log_retention: number;
    waf_event_retention: number;
    stream_access_log_retention: number;
    sla_purge_enabled: boolean;
    sla_purge_retention_days: number;
    sla_purge_schedule: string;
    waf_whitelist_ips: string;
    max_active_probes: number;
    loadtest_max_concurrency: number;
    loadtest_max_duration_s: number;
    loadtest_max_rps: number;
    management_cert_pem_path: string;
    management_key_pem_path: string;
  }

  interface Props {
    settingsForm: SettingsFormShape;
    /**
     * Server-authoritative field bounds and defaults (Story 8.10 AC #7).
     * Empty if the schema could not be read: the inputs then hold no
     * range of their own and the server's answer names it.
     */
    schema: SettingsFieldBounds;
    expanded: boolean;
    toggleSection: () => void;
    settingsSaving: boolean;
    settingsError: string;
    /** Whether this section holds a change the page has not saved. */
    dirty: boolean;
    onSave: () => void | Promise<void>;
  }

  let {
    settingsForm = $bindable(),
    schema,
    expanded,
    toggleSection,
    settingsSaving,
    settingsError,
    dirty,
    onSave,
  }: Props = $props();

  const bound = (field: string): SettingsBound => settingsBound(schema, field);

  const c = $derived({
    hcInterval: bound('default_health_check_interval_s'),
    healthProbes: bound('health_max_concurrent_probes'),
    certWarn: bound('cert_warning_days'),
    certCrit: bound('cert_critical_days'),
    maxGlobal: bound('max_global_connections'),
    flood: bound('flood_threshold_rps'),
    floodStrict: bound('flood_strict_rps'),
    headerTimeout: bound('header_timeout_s'),
    idleTimeout: bound('downstream_idle_timeout_s'),
    drainTimeout: bound('worker_drain_timeout_s'),
    streamSocketCap: bound('stream_listen_socket_cap'),
    transferTimeout: bound('stream_transfer_timeout_ms'),
    wafBanThreshold: bound('waf_ban_threshold'),
    wafBanDur: bound('waf_ban_duration_s'),
    wafScanBudget: bound('waf_body_scan_max_inflight_bytes'),
    logRet: bound('access_log_retention'),
    wafRet: bound('waf_event_retention'),
    streamLogRet: bound('stream_access_log_retention'),
    slaPurge: bound('sla_purge_retention_days'),
    activeProbes: bound('max_active_probes'),
    loadConcurrency: bound('loadtest_max_concurrency'),
    loadDuration: bound('loadtest_max_duration_s'),
    loadRps: bound('loadtest_max_rps'),
  });

  // The defaults the hints state, as the schema publishes them.
  const defaultOf = (field: string): number | null => settingsNumberDefault(schema, field);
  const d = $derived({
    idleTimeout: defaultOf('downstream_idle_timeout_s'),
    wafBanThreshold: defaultOf('waf_ban_threshold'),
    wafBanDur: defaultOf('waf_ban_duration_s'),
    wafScanBudget: defaultOf('waf_body_scan_max_inflight_bytes'),
    drainTimeout: defaultOf('worker_drain_timeout_s'),
    streamSocketCap: defaultOf('stream_listen_socket_cap'),
    transferTimeout: defaultOf('stream_transfer_timeout_ms'),
  });
  const transferSwitchDefault = $derived(settingsBooleanDefault(schema, 'stream_transfer_on_upgrade'));

  // Derived rather than set on blur: a value the form holds is judged
  // whatever put it there, and a section with an error cannot save.
  const hcIntervalErr = $derived(integerInRange(settingsForm.default_health_check_interval_s, c.hcInterval));
  const healthProbesErr = $derived(integerInRange(settingsForm.health_max_concurrent_probes, c.healthProbes));
  const certWarnErr = $derived(integerInRange(settingsForm.cert_warning_days, c.certWarn));
  // The server refuses a warning threshold at or below the critical one
  // (`GlobalSettings::validate_cross_fields`): the warning must come first.
  const certCritErr = $derived(
    integerInRange(settingsForm.cert_critical_days, c.certCrit) ??
      (certWarnErr === null && Number(settingsForm.cert_warning_days) <= Number(settingsForm.cert_critical_days)
        ? `must be below the warning threshold (${settingsForm.cert_warning_days})`
        : null),
  );
  const maxGlobalErr = $derived(integerInRange(settingsForm.max_global_connections, c.maxGlobal));
  const floodErr = $derived(integerInRange(settingsForm.flood_threshold_rps, c.flood));
  // The server refuses a strict rate at or above the threshold while
  // both are set (`GlobalSettings::validate_cross_fields`); `0` is
  // "auto", half the threshold, and exempt.
  const floodStrictErr = $derived.by(() => {
    const outOfRange = integerInRange(settingsForm.flood_strict_rps, c.floodStrict);
    const threshold = Number(settingsForm.flood_threshold_rps);
    const strict = Number(settingsForm.flood_strict_rps);
    return (
      outOfRange ??
      (threshold > 0 && strict > 0 && strict >= threshold
        ? `must be below the flood detection threshold (${threshold}) while both are set; 0 = half the threshold`
        : null)
    );
  });
  const headerTimeoutErr = $derived(integerInRange(settingsForm.header_timeout_s, c.headerTimeout));
  const idleTimeoutErr = $derived(integerInRange(settingsForm.downstream_idle_timeout_s, c.idleTimeout));
  const drainTimeoutErr = $derived(integerInRange(settingsForm.worker_drain_timeout_s, c.drainTimeout));
  const streamSocketCapErr = $derived(integerInRange(settingsForm.stream_listen_socket_cap, c.streamSocketCap));
  const transferTimeoutErr = $derived(integerInRange(settingsForm.stream_transfer_timeout_ms, c.transferTimeout));
  const wafBanThresholdErr = $derived(integerInRange(settingsForm.waf_ban_threshold, c.wafBanThreshold));
  const wafBanDurErr = $derived(integerInRange(settingsForm.waf_ban_duration_s, c.wafBanDur));
  const wafScanBudgetErr = $derived(integerInRange(settingsForm.waf_body_scan_max_inflight_bytes, c.wafScanBudget));
  const wafWhitelistErr = $derived(cidrListError(settingsForm.waf_whitelist_ips));
  const logRetErr = $derived(integerInRange(settingsForm.access_log_retention, c.logRet));
  const wafRetErr = $derived(integerInRange(settingsForm.waf_event_retention, c.wafRet));
  const streamLogRetErr = $derived(integerInRange(settingsForm.stream_access_log_retention, c.streamLogRet));
  // Judged only while the purge is on: the server ignores the window
  // of a disabled purge, and the field is not shown then.
  const slaPurgeErr = $derived(
    settingsForm.sla_purge_enabled ? integerInRange(settingsForm.sla_purge_retention_days, c.slaPurge) : null,
  );
  const activeProbesErr = $derived(integerInRange(settingsForm.max_active_probes, c.activeProbes));
  const loadConcurrencyErr = $derived(integerInRange(settingsForm.loadtest_max_concurrency, c.loadConcurrency));
  const loadDurationErr = $derived(integerInRange(settingsForm.loadtest_max_duration_s, c.loadDuration));
  const loadRpsErr = $derived(integerInRange(settingsForm.loadtest_max_rps, c.loadRps));

  const managementCertErr = $derived(validateAbsolutePath(settingsForm.management_cert_pem_path));
  const managementKeyErr = $derived(validateAbsolutePath(settingsForm.management_key_pem_path));
  // Not an error: the server stores either path alone. The override only
  // takes effect with both, so one alone is worth saying.
  const managementTlsHalfSet = $derived(
    (settingsForm.management_cert_pem_path.trim() === '') !== (settingsForm.management_key_pem_path.trim() === ''),
  );

  const hasFieldError = $derived(
    [
      managementCertErr, managementKeyErr,
      hcIntervalErr, healthProbesErr, certWarnErr, certCritErr, maxGlobalErr, floodErr,
      floodStrictErr, headerTimeoutErr, idleTimeoutErr, drainTimeoutErr, streamSocketCapErr, transferTimeoutErr,
      wafBanThresholdErr, wafBanDurErr, wafScanBudgetErr, wafWhitelistErr, logRetErr, wafRetErr,
      streamLogRetErr, slaPurgeErr, activeProbesErr, loadConcurrencyErr, loadDurationErr, loadRpsErr,
    ].some((err) => err !== null),
  );
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Global configuration</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      {#if $settingsReadOnlyReason}
        <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
      {/if}
      <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
        <legend class="sr-only">Global configuration</legend>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="mgmt-port">Management port</label>
          <ScopeBadge field="management_port" />
        </div>
        <input id="mgmt-port" type="number" bind:value={settingsForm.management_port} min="1" max="65535" disabled />
        <span class="hint">Read-only - requires restart to change</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="mgmt-cert-path">Management TLS certificate path</label>
          <ScopeBadge field="management_cert_pem_path" />
        </div>
        <input id="mgmt-cert-path" type="text" bind:value={settingsForm.management_cert_pem_path} placeholder="/etc/lorica/management/fullchain.pem" autocomplete="off" spellcheck="false" />
        {#if managementCertErr}<span class="field-error" role="alert">{managementCertErr}</span>{/if}
        <span class="hint">Absolute path to the PEM certificate chain the management listener serves instead of its self-signed certificate. Empty = the self-signed one.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="mgmt-key-path">Management TLS private key path</label>
          <ScopeBadge field="management_key_pem_path" />
        </div>
        <input id="mgmt-key-path" type="text" bind:value={settingsForm.management_key_pem_path} placeholder="/etc/lorica/management/privkey.pem" autocomplete="off" spellcheck="false" />
        {#if managementKeyErr}<span class="field-error" role="alert">{managementKeyErr}</span>{/if}
        <span class="hint">Absolute path to the PEM private key paired with the certificate. The listener reads both when it starts, so a change takes effect at the next restart.</span>
        {#if managementTlsHalfSet}
          <span class="hint" role="note">Only one of the two paths is set: the listener keeps its self-signed certificate until both are.</span>
        {/if}
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="log-level">Log level</label>
          <ScopeBadge field="log_level" />
        </div>
        <select id="log-level" bind:value={settingsForm.log_level}>
          <option value="trace">trace</option>
          <option value="debug">debug</option>
          <option value="info">info</option>
          <option value="warn">warn</option>
          <option value="error">error</option>
        </select>
        <span class="hint">When the service runs with <code>RUST_LOG</code> set, that variable pins the log filter: the level saved here is stored, and applies only once <code>RUST_LOG</code> is unset.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="hc-interval">Default health check interval (seconds)</label>
          <ScopeBadge field="default_health_check_interval_s" />
        </div>
        <input id="hc-interval" type="number" bind:value={settingsForm.default_health_check_interval_s} min={c.hcInterval.min} max={c.hcInterval.max} />
        {#if hcIntervalErr}<span class="field-error" role="alert">{hcIntervalErr}</span>{/if}
        <span class="hint">A backend is never probed more often than every {HEALTH_PROBE_MIN_INTERVAL_S} seconds; a shorter interval is stored and probes at that pace.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="health-max-probes">Max concurrent health probes</label>
          <ScopeBadge field="health_max_concurrent_probes" />
        </div>
        <input id="health-max-probes" type="number" bind:value={settingsForm.health_max_concurrent_probes} min={c.healthProbes.min} max={c.healthProbes.max} />
        {#if healthProbesErr}<span class="field-error" role="alert">{healthProbesErr}</span>{/if}
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="cert-warn">Certificate warning threshold (days)</label>
          <ScopeBadge field="cert_warning_days" />
        </div>
        <input id="cert-warn" type="number" bind:value={settingsForm.cert_warning_days} min={c.certWarn.min} max={c.certWarn.max} />
        {#if certWarnErr}<span class="field-error" role="alert">{certWarnErr}</span>{/if}
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="cert-crit">Certificate critical threshold (days)</label>
          <ScopeBadge field="cert_critical_days" />
        </div>
        <input id="cert-crit" type="number" bind:value={settingsForm.cert_critical_days} min={c.certCrit.min} max={c.certCrit.max} />
        {#if certCritErr}<span class="field-error" role="alert">{certCritErr}</span>{/if}
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="max-global-conn">Max global connections</label>
          <ScopeBadge field="max_global_connections" />
        </div>
        <input id="max-global-conn" type="number" bind:value={settingsForm.max_global_connections} min={c.maxGlobal.min} max={c.maxGlobal.max} />
        {#if maxGlobalErr}<span class="field-error" role="alert">{maxGlobalErr}</span>{/if}
        <span class="hint">0 = unlimited. New requests get 503 once the limit is reached. Counted per process: with workers, each worker allows this many, so the node allows up to the worker count times this value.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="flood-threshold">Flood detection threshold (RPS)</label>
          <ScopeBadge field="flood_threshold_rps" />
        </div>
        <input id="flood-threshold" type="number" bind:value={settingsForm.flood_threshold_rps} min={c.flood.min} max={c.flood.max} />
        {#if floodErr}<span class="field-error" role="alert">{floodErr}</span>{/if}
        <span class="hint">0 = disabled. While the proxy-wide rate is above it, every client is held to the flood strict rate below.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="flood-strict">Flood strict rate (RPS per IP)</label>
          <ScopeBadge field="flood_strict_rps" />
        </div>
        <input id="flood-strict" type="number" bind:value={settingsForm.flood_strict_rps} min={c.floodStrict.min} max={c.floodStrict.max} />
        {#if floodStrictErr}<span class="field-error" role="alert">{floodStrictErr}</span>{/if}
        <span class="hint">Per-IP admission rate while the proxy is in flood mode. 0 = auto (half the threshold). When set, it must be below the threshold.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="header-timeout">Header timeout (seconds)</label>
          <ScopeBadge field="header_timeout_s" />
        </div>
        <input id="header-timeout" type="number" bind:value={settingsForm.header_timeout_s} min={c.headerTimeout.min} max={c.headerTimeout.max} />
        {#if headerTimeoutErr}<span class="field-error" role="alert">{headerTimeoutErr}</span>{/if}
        <span class="hint">Time a client has to send its whole request header, from its first byte, before it is answered 408 and disconnected, on every route (a slowloris floor). There is no "off" value: per-route thresholds are judged only once the header is complete and cannot cut one still arriving.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="idle-timeout">Idle connection timeout (seconds)</label>
          <ScopeBadge field="downstream_idle_timeout_s" />
        </div>
        <input id="idle-timeout" type="number" bind:value={settingsForm.downstream_idle_timeout_s} min={c.idleTimeout.min} max={c.idleTimeout.max} />
        {#if idleTimeoutErr}<span class="field-error" role="alert">{idleTimeoutErr}</span>{/if}
        <span class="hint">How long a client connection may sit idle before the proxy closes it: an HTTP/1.1 keep-alive connection between requests, an HTTP/2 connection with no request in flight{#if d.idleTimeout !== null} (default {d.idleTimeout}){/if}. A response still streaming and a WebSocket are not idle. There is no "no limit" value. Applies to connections and keep-alive waits that start after the save.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="waf-ban-threshold">WAF auto-ban threshold</label>
          <ScopeBadge field="waf_ban_threshold" />
        </div>
        <input id="waf-ban-threshold" type="number" bind:value={settingsForm.waf_ban_threshold} min={c.wafBanThreshold.min} max={c.wafBanThreshold.max} />
        {#if wafBanThresholdErr}<span class="field-error" role="alert">{wafBanThresholdErr}</span>{/if}
        <span class="hint">Ban an IP after this many WAF blocks (0 = disabled{#if d.wafBanThreshold !== null}, default {d.wafBanThreshold}{/if}). With workers, the blocks are counted across all of them, and the ban applies on every worker.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="waf-ban-duration">WAF ban duration (seconds)</label>
          <ScopeBadge field="waf_ban_duration_s" />
        </div>
        <input id="waf-ban-duration" type="number" bind:value={settingsForm.waf_ban_duration_s} min={c.wafBanDur.min} max={c.wafBanDur.max} />
        {#if wafBanDurErr}<span class="field-error" role="alert">{wafBanDurErr}</span>{/if}
        <span class="hint">How long to ban{#if d.wafBanDur !== null}, default {d.wafBanDur} s{/if}{#if c.wafBanDur.max !== null}, max {Math.floor(c.wafBanDur.max / 86_400)} days{/if}.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="waf-scan-budget">WAF body scan budget (bytes)</label>
          <ScopeBadge field="waf_body_scan_max_inflight_bytes" />
        </div>
        <input id="waf-scan-budget" type="number" bind:value={settingsForm.waf_body_scan_max_inflight_bytes} min={c.wafScanBudget.min} max={c.wafScanBudget.max} />
        {#if wafScanBudgetErr}<span class="field-error" role="alert">{wafScanBudgetErr}</span>{/if}
        <span class="hint">Ceiling on the bytes held in WAF body-scan buffers at once{#if d.wafScanBudget !== null} (default {d.wafScanBudget} = {formatByteLimit(d.wafScanBudget)}){/if}. The budget is per process, so worker mode multiplies it by the worker count. A request that would exceed it is let through UNSCANNED rather than rejected, and raises a skipped-budget WAF event.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="waf-whitelist">WAF whitelist IPs</label>
          <ScopeBadge field="waf_whitelist_ips" />
        </div>
        <textarea id="waf-whitelist" rows="3" bind:value={settingsForm.waf_whitelist_ips} placeholder="203.0.113.50&#10;10.0.0.0/8"></textarea>
        {#if wafWhitelistErr}<span class="field-error" role="alert">{wafWhitelistErr}</span>{/if}
        <span class="hint">One IP or CIDR per line. These IPs bypass WAF, rate limiting, IP blocklist, and auto-ban entirely. Use for admin/operator IPs.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="s-log-retention">Access log retention (entries)</label>
          <ScopeBadge field="access_log_retention" />
        </div>
        <input id="s-log-retention" type="number" min={c.logRet.min} max={c.logRet.max} bind:value={settingsForm.access_log_retention} />
        {#if logRetErr}<span class="field-error" role="alert">{logRetErr}</span>{/if}
        <span class="hint">Maximum entries in persistent log store (0 = unlimited).</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="s-waf-retention">WAF event retention (entries)</label>
          <ScopeBadge field="waf_event_retention" />
        </div>
        <input id="s-waf-retention" type="number" min={c.wafRet.min} max={c.wafRet.max} bind:value={settingsForm.waf_event_retention} />
        {#if wafRetErr}<span class="field-error" role="alert">{wafRetErr}</span>{/if}
        <span class="hint">Maximum WAF events in persistent store (0 = unlimited).</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="s-stream-log-retention">Stream access log retention (entries)</label>
          <ScopeBadge field="stream_access_log_retention" />
        </div>
        <input id="s-stream-log-retention" type="number" min={c.streamLogRet.min} max={c.streamLogRet.max} bind:value={settingsForm.stream_access_log_retention} />
        {#if streamLogRetErr}<span class="field-error" role="alert">{streamLogRetErr}</span>{/if}
        <span class="hint">Maximum stream connection and session rows in the persistent store (0 = unlimited). Kept apart from the HTTP access log, so a busy UDP stream cannot evict HTTP rows nor the reverse.</span>
      </div>

      <h3 class="settings-subheading">Draining and streams</h3>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="worker-drain-timeout">Drain timeout (seconds)</label>
          <ScopeBadge field="worker_drain_timeout_s" />
        </div>
        <input id="worker-drain-timeout" type="number" bind:value={settingsForm.worker_drain_timeout_s} min={c.drainTimeout.min} max={c.drainTimeout.max} />
        {#if drainTimeoutErr}<span class="field-error" role="alert">{drainTimeoutErr}</span>{/if}
        <span class="hint">How long a stop, or a stream that is removed, disabled or moved, gives established connections and in-flight requests to finish before closing what is left{#if d.drainTimeout !== null}, default {d.drainTimeout}{/if}{#if c.drainTimeout.max !== null}, at most {c.drainTimeout.max}{/if}. A stop ends as soon as the traffic is gone; under systemd it extends the unit's stop timeout while it drains.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="stream-socket-cap">Stream listening socket cap</label>
          <ScopeBadge field="stream_listen_socket_cap" />
        </div>
        <input id="stream-socket-cap" type="number" bind:value={settingsForm.stream_listen_socket_cap} min={c.streamSocketCap.min} max={c.streamSocketCap.max} />
        {#if streamSocketCapErr}<span class="field-error" role="alert">{streamSocketCapErr}</span>{/if}
        <span class="hint">Listening sockets the streams of one node may hold in all, one per port{#if d.streamSocketCap !== null} (default {d.streamSocketCap}){/if}. A stream write that would take a node past it is refused; the System page shows each node's budget.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="stream-transfer-toggle" class="settings-toggle">
            <input id="stream-transfer-toggle" type="checkbox" bind:checked={settingsForm.stream_transfer_on_upgrade} />
            Transfer stream connections on a hot upgrade
          </label>
          <ScopeBadge field="stream_transfer_on_upgrade" />
        </div>
        <span class="hint">A hot upgrade hands the established TCP connections and open UDP sessions of each stream to the new worker generation, which carries on forwarding them with no reconnect{#if transferSwitchDefault !== null} ({transferSwitchDefault ? 'on' : 'off'} by default){/if}. Workers mode only. A stream that terminates or originates TLS always drains, and a stream whose own transfer setting is off drains too. Off, every upgrade drains stream connections within the drain timeout above.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="stream-transfer-timeout">Transfer timeout (milliseconds)</label>
          <ScopeBadge field="stream_transfer_timeout_ms" />
        </div>
        <input id="stream-transfer-timeout" type="number" bind:value={settingsForm.stream_transfer_timeout_ms} min={c.transferTimeout.min} max={c.transferTimeout.max} />
        {#if transferTimeoutErr}<span class="field-error" role="alert">{transferTimeoutErr}</span>{/if}
        <span class="hint">The bound on each step of an outgoing worker's handover (waiting for the new worker, parking, handing over, committing): a step that takes longer makes it take every connection back and drain it{#if d.transferTimeout !== null}, default {d.transferTimeout}{/if}{#if c.transferTimeout.min !== null && c.transferTimeout.max !== null}, {c.transferTimeout.min} to {c.transferTimeout.max}{/if}. It bounds each step, not the whole handover, and the connections being handed over forward nothing from the park to the commit, so the pause their clients can see is a few times this value at most.</span>
      </div>

      <h3 class="settings-subheading">Probes and load tests</h3>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="max-active-probes">Max active probes</label>
          <ScopeBadge field="max_active_probes" />
        </div>
        <input id="max-active-probes" type="number" bind:value={settingsForm.max_active_probes} min={c.activeProbes.min} max={c.activeProbes.max} />
        {#if activeProbesErr}<span class="field-error" role="alert">{activeProbesErr}</span>{/if}
        <span class="hint">Synthetic probes that run at once. Enabled probes past this many do not run.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="loadtest-max-concurrency">Load test concurrency ceiling</label>
          <ScopeBadge field="loadtest_max_concurrency" />
        </div>
        <input id="loadtest-max-concurrency" type="number" bind:value={settingsForm.loadtest_max_concurrency} min={c.loadConcurrency.min} max={c.loadConcurrency.max} />
        {#if loadConcurrencyErr}<span class="field-error" role="alert">{loadConcurrencyErr}</span>{/if}
        <span class="hint">A load test with more concurrent connections than this asks for confirmation before it runs.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="loadtest-max-duration">Load test duration ceiling (seconds)</label>
          <ScopeBadge field="loadtest_max_duration_s" />
        </div>
        <input id="loadtest-max-duration" type="number" bind:value={settingsForm.loadtest_max_duration_s} min={c.loadDuration.min} max={c.loadDuration.max} />
        {#if loadDurationErr}<span class="field-error" role="alert">{loadDurationErr}</span>{/if}
        <span class="hint">A load test longer than this asks for confirmation before it runs.</span>
      </div>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="loadtest-max-rps">Load test rate ceiling (RPS)</label>
          <ScopeBadge field="loadtest_max_rps" />
        </div>
        <input id="loadtest-max-rps" type="number" bind:value={settingsForm.loadtest_max_rps} min={c.loadRps.min} max={c.loadRps.max} />
        {#if loadRpsErr}<span class="field-error" role="alert">{loadRpsErr}</span>{/if}
        <span class="hint">A load test faster than this asks for confirmation before it runs.</span>
      </div>

      <h3 class="settings-subheading">SLA data purge</h3>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="sla-purge-toggle" class="settings-toggle">
            <input id="sla-purge-toggle" type="checkbox" bind:checked={settingsForm.sla_purge_enabled} />
            Enable automatic SLA purge
          </label>
          <ScopeBadge field="sla_purge_enabled" />
        </div>
      </div>
      {#if settingsForm.sla_purge_enabled}
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="sla-purge-days">Purge SLA data older than (days)</label>
            <ScopeBadge field="sla_purge_retention_days" />
          </div>
          <input id="sla-purge-days" type="number" min={c.slaPurge.min} max={c.slaPurge.max} bind:value={settingsForm.sla_purge_retention_days} />
          {#if slaPurgeErr}<span class="field-error" role="alert">{slaPurgeErr}</span>{/if}
          <span class="hint">Buckets older than this will be permanently deleted.</span>
        </div>
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="sla-purge-schedule">Purge schedule</label>
            <ScopeBadge field="sla_purge_schedule" />
          </div>
          <select id="sla-purge-schedule" bind:value={settingsForm.sla_purge_schedule}>
            <option value="first_of_month">First day of the month</option>
            <option value="daily">Daily (rolling)</option>
            <optgroup label="Specific day of month">
              {#each Array.from({ length: 28 }, (_, i) => i + 1) as day (day)}
                <option value={String(day)}>Day {day}</option>
              {/each}
            </optgroup>
          </select>
          <span class="hint">When the purge job runs.</span>
        </div>
      {/if}

      </fieldset>

      <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={hasFieldError} {onSave} />
    </div>
  {/if}
</section>
