/**
 * The Settings page's form over `GET /api/v1/settings`, and the write
 * it turns into.
 *
 * The form holds every field in its user-facing shape (address lists one
 * entry per line, modes in octal, optional ids as text). A save sends
 * only the fields of the section being saved whose wire value differs
 * from the document the page last loaded, so a save never writes back a
 * field the operator did not touch: not another section's edits, not a
 * value an automation token or a second admin changed meanwhile, not the
 * security presets, which the form does not hold at all.
 */

import type {
  AiBotSpoofedFallback,
  BuiltinSecurityPreset,
  GlobalSettingsResponse,
  ProxyProtocolMode,
  SettingsFieldBounds,
  SettingsFieldSchema,
  SettingsSchemaResponse,
  UpdateSettingsRequest,
} from './api';
import { parseOctalMode, validateCidr } from './validators';

export interface SettingsForm {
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
  max_active_probes: number;
  loadtest_max_concurrency: number;
  loadtest_max_duration_s: number;
  loadtest_max_rps: number;
  trusted_proxies: string;
  proxy_protocol_http: ProxyProtocolMode;
  proxy_protocol_https: ProxyProtocolMode;
  proxy_protocol_trusted_cidrs: string;
  waf_whitelist_ips: string;
  connection_deny_cidrs: string;
  connection_allow_cidrs: string;
  automation_allowed_cidrs: string;
  otlp_endpoint: string;
  otlp_protocol: string;
  otlp_service_name: string;
  otlp_sampling_ratio: number;
  geoip_db_path: string;
  geoip_auto_update_enabled: boolean;
  asn_db_path: string;
  asn_auto_update_enabled: boolean;
  syslog_endpoint: string;
  syslog_transport: string;
  syslog_facility: number;
  syslog_severity_access: number;
  syslog_severity_waf: number;
  syslog_severity_audit: number;
  syslog_access_enabled: boolean;
  syslog_waf_enabled: boolean;
  syslog_audit_enabled: boolean;
  syslog_capture_enabled: boolean;
  syslog_stream_enabled: boolean;
  syslog_tls_ca_pem: string;
  syslog_tls_client_cert_pem: string;
  syslog_tls_client_key_pem: string;
  syslog_extra_sd: string;
  otlp_logs_enabled: boolean;
  otlp_logs_auth_header: string;
  otlp_logs_access_enabled: boolean;
  otlp_logs_waf_enabled: boolean;
  otlp_logs_audit_enabled: boolean;
  otlp_logs_capture_enabled: boolean;
  otlp_logs_stream_enabled: boolean;
  audit_log_retention_days: number;
  /** Text, so an empty input reads as "no cap", which the wire spells 0. */
  connection_limits_per_ip: string;
  bot_stash_max_entries: number;
  bot_stash_per_prefix_max: number;
  mirror_max_concurrent_per_route: number;
  mirror_max_concurrent_global: number;
  cert_export_enabled: boolean;
  cert_export_dir: string;
  /** Text, so an empty input clears the id (the wire's `null`). */
  cert_export_owner_uid: string;
  cert_export_group_gid: string;
  /** Octal, as the operator types it ("640"). */
  cert_export_file_mode: string;
  cert_export_dir_mode: string;
  management_cert_pem_path: string;
  management_key_pem_path: string;
  metrics_require_auth: boolean;
  /** The `**REDACTED**` sentinel while a stored token is left alone. */
  prometheus_scrape_token: string;
  ai_bot_treat_spoofed_as: AiBotSpoofedFallback;
  ai_bot_inject_headers: boolean;
  upgrade_signing_pubkey_path: string;
  password_min_length: number;
  password_require_complexity: boolean;
}

/** What the server answers in place of a stored secret, and takes back as "unchanged". */
export const REDACTED_SECRET = '**REDACTED**';

export type SettingsFormField = keyof SettingsForm;

/**
 * Which section of the page edits which field. Each section saves its
 * own fields and nothing else, so an edit left unsaved in one section is
 * never written by another section's Save.
 */
export const SETTINGS_FORM_SECTIONS = {
  global: [
    'management_port',
    'log_level',
    'default_health_check_interval_s',
    'health_max_concurrent_probes',
    'cert_warning_days',
    'cert_critical_days',
    'max_global_connections',
    'flood_threshold_rps',
    'flood_strict_rps',
    'header_timeout_s',
    'downstream_idle_timeout_s',
    'worker_drain_timeout_s',
    'stream_listen_socket_cap',
    'stream_transfer_on_upgrade',
    'stream_transfer_timeout_ms',
    'waf_ban_threshold',
    'waf_ban_duration_s',
    'waf_body_scan_max_inflight_bytes',
    'waf_whitelist_ips',
    'access_log_retention',
    'waf_event_retention',
    'stream_access_log_retention',
    'sla_purge_enabled',
    'sla_purge_retention_days',
    'sla_purge_schedule',
    'max_active_probes',
    'loadtest_max_concurrency',
    'loadtest_max_duration_s',
    'loadtest_max_rps',
    'management_cert_pem_path',
    'management_key_pem_path',
  ],
  network: [
    'trusted_proxies',
    'proxy_protocol_http',
    'proxy_protocol_https',
    'proxy_protocol_trusted_cidrs',
    'connection_deny_cidrs',
    'connection_allow_cidrs',
    'automation_allowed_cidrs',
    'geoip_db_path',
    'geoip_auto_update_enabled',
    'asn_db_path',
    'asn_auto_update_enabled',
    'audit_log_retention_days',
    'connection_limits_per_ip',
    'bot_stash_max_entries',
    'bot_stash_per_prefix_max',
    'mirror_max_concurrent_per_route',
    'mirror_max_concurrent_global',
  ],
  observability: [
    'otlp_endpoint',
    'otlp_protocol',
    'otlp_service_name',
    'otlp_sampling_ratio',
    'metrics_require_auth',
    'prometheus_scrape_token',
  ],
  log_export: [
    'syslog_endpoint',
    'syslog_transport',
    'syslog_facility',
    'syslog_severity_access',
    'syslog_severity_waf',
    'syslog_severity_audit',
    'syslog_access_enabled',
    'syslog_waf_enabled',
    'syslog_audit_enabled',
    'syslog_capture_enabled',
    'syslog_stream_enabled',
    'syslog_tls_ca_pem',
    'syslog_tls_client_cert_pem',
    'syslog_tls_client_key_pem',
    'syslog_extra_sd',
    'otlp_logs_enabled',
    'otlp_logs_auth_header',
    'otlp_logs_access_enabled',
    'otlp_logs_waf_enabled',
    'otlp_logs_audit_enabled',
    'otlp_logs_capture_enabled',
    'otlp_logs_stream_enabled',
  ],
  cert_export: [
    'cert_export_enabled',
    'cert_export_dir',
    'cert_export_owner_uid',
    'cert_export_group_gid',
    'cert_export_file_mode',
    'cert_export_dir_mode',
  ],
  ai_crawlers: ['ai_bot_treat_spoofed_as', 'ai_bot_inject_headers'],
  binary_upgrade: ['upgrade_signing_pubkey_path'],
  users_access: ['password_min_length', 'password_require_complexity'],
} as const satisfies Record<string, readonly SettingsFormField[]>;

export type SettingsFormSection = keyof typeof SETTINGS_FORM_SECTIONS;

/** The sections, in page order, for the code that walks them all. */
export const SETTINGS_FORM_SECTION_NAMES = Object.keys(SETTINGS_FORM_SECTIONS) as SettingsFormSection[];

function joinLines(list: string[] | null | undefined): string {
  return (list ?? []).join('\n');
}

function octal(mode: number): string {
  return mode.toString(8);
}

/** The form for a settings document, as the page shows it. */
export function settingsToForm(s: GlobalSettingsResponse): SettingsForm {
  return {
    management_port: s.management_port,
    log_level: s.log_level,
    default_health_check_interval_s: s.default_health_check_interval_s,
    health_max_concurrent_probes: s.health_max_concurrent_probes,
    cert_warning_days: s.cert_warning_days,
    cert_critical_days: s.cert_critical_days,
    max_global_connections: s.max_global_connections,
    flood_threshold_rps: s.flood_threshold_rps,
    flood_strict_rps: s.flood_strict_rps,
    header_timeout_s: s.header_timeout_s,
    downstream_idle_timeout_s: s.downstream_idle_timeout_s,
    worker_drain_timeout_s: s.worker_drain_timeout_s,
    stream_listen_socket_cap: s.stream_listen_socket_cap,
    stream_transfer_on_upgrade: s.stream_transfer_on_upgrade,
    stream_transfer_timeout_ms: s.stream_transfer_timeout_ms,
    waf_ban_threshold: s.waf_ban_threshold,
    waf_ban_duration_s: s.waf_ban_duration_s,
    waf_body_scan_max_inflight_bytes: s.waf_body_scan_max_inflight_bytes,
    access_log_retention: s.access_log_retention,
    waf_event_retention: s.waf_event_retention,
    stream_access_log_retention: s.stream_access_log_retention,
    sla_purge_enabled: s.sla_purge_enabled,
    sla_purge_retention_days: s.sla_purge_retention_days,
    sla_purge_schedule: s.sla_purge_schedule,
    max_active_probes: s.max_active_probes,
    loadtest_max_concurrency: s.loadtest_max_concurrency,
    loadtest_max_duration_s: s.loadtest_max_duration_s,
    loadtest_max_rps: s.loadtest_max_rps,
    trusted_proxies: joinLines(s.trusted_proxies),
    proxy_protocol_http: s.proxy_protocol_http,
    proxy_protocol_https: s.proxy_protocol_https,
    proxy_protocol_trusted_cidrs: joinLines(s.proxy_protocol_trusted_cidrs),
    waf_whitelist_ips: joinLines(s.waf_whitelist_ips),
    connection_deny_cidrs: joinLines(s.connection_deny_cidrs),
    connection_allow_cidrs: joinLines(s.connection_allow_cidrs),
    automation_allowed_cidrs: joinLines(s.automation_allowed_cidrs),
    otlp_endpoint: s.otlp_endpoint ?? '',
    otlp_protocol: s.otlp_protocol,
    otlp_service_name: s.otlp_service_name,
    otlp_sampling_ratio: s.otlp_sampling_ratio,
    geoip_db_path: s.geoip_db_path ?? '',
    geoip_auto_update_enabled: s.geoip_auto_update_enabled,
    asn_db_path: s.asn_db_path ?? '',
    asn_auto_update_enabled: s.asn_auto_update_enabled,
    syslog_endpoint: s.syslog_endpoint ?? '',
    syslog_transport: s.syslog_transport,
    syslog_facility: s.syslog_facility,
    syslog_severity_access: s.syslog_severity_access,
    syslog_severity_waf: s.syslog_severity_waf,
    syslog_severity_audit: s.syslog_severity_audit,
    syslog_access_enabled: s.syslog_access_enabled,
    syslog_waf_enabled: s.syslog_waf_enabled,
    syslog_audit_enabled: s.syslog_audit_enabled,
    syslog_capture_enabled: s.syslog_capture_enabled,
    syslog_stream_enabled: s.syslog_stream_enabled,
    syslog_tls_ca_pem: s.syslog_tls_ca_pem ?? '',
    syslog_tls_client_cert_pem: s.syslog_tls_client_cert_pem ?? '',
    syslog_tls_client_key_pem: s.syslog_tls_client_key_pem ?? '',
    syslog_extra_sd: s.syslog_extra_sd ?? '',
    otlp_logs_enabled: s.otlp_logs_enabled,
    otlp_logs_auth_header: s.otlp_logs_auth_header ?? '',
    otlp_logs_access_enabled: s.otlp_logs_access_enabled,
    otlp_logs_waf_enabled: s.otlp_logs_waf_enabled,
    otlp_logs_audit_enabled: s.otlp_logs_audit_enabled,
    otlp_logs_capture_enabled: s.otlp_logs_capture_enabled,
    otlp_logs_stream_enabled: s.otlp_logs_stream_enabled,
    audit_log_retention_days: s.audit_log_retention_days,
    connection_limits_per_ip: s.connection_limits_per_ip != null ? String(s.connection_limits_per_ip) : '',
    bot_stash_max_entries: s.bot_stash_max_entries,
    bot_stash_per_prefix_max: s.bot_stash_per_prefix_max,
    mirror_max_concurrent_per_route: s.mirror_max_concurrent_per_route,
    mirror_max_concurrent_global: s.mirror_max_concurrent_global,
    cert_export_enabled: s.cert_export_enabled,
    cert_export_dir: s.cert_export_dir ?? '',
    cert_export_owner_uid: s.cert_export_owner_uid != null ? String(s.cert_export_owner_uid) : '',
    cert_export_group_gid: s.cert_export_group_gid != null ? String(s.cert_export_group_gid) : '',
    cert_export_file_mode: octal(s.cert_export_file_mode),
    cert_export_dir_mode: octal(s.cert_export_dir_mode),
    management_cert_pem_path: s.management_cert_pem_path ?? '',
    management_key_pem_path: s.management_key_pem_path ?? '',
    metrics_require_auth: s.metrics_require_auth,
    prometheus_scrape_token: s.prometheus_scrape_token ?? '',
    ai_bot_treat_spoofed_as: s.ai_bot_treat_spoofed_as,
    ai_bot_inject_headers: s.ai_bot_inject_headers,
    upgrade_signing_pubkey_path: s.upgrade_signing_pubkey_path ?? '',
    password_min_length: s.password_min_length,
    password_require_complexity: s.password_require_complexity,
  };
}

/** One entry of an address list, with the textarea line it is on. */
export interface ListEntry {
  /** 1-based, counting blank lines, so it is the line the operator sees. */
  line: number;
  value: string;
}

/**
 * The entries of a one-per-line list. Only a newline separates two
 * entries: the server takes each array element as one address, so a
 * comma inside a line is part of that entry, and the form must judge it
 * the same way rather than accept a line the save is then refused for.
 */
export function listEntries(text: string): ListEntry[] {
  return text
    .split('\n')
    .map((value, i) => ({ line: i + 1, value: value.trim() }))
    .filter((entry) => entry.value.length > 0);
}

/** The first malformed entry of a one-per-line CIDR list, or null. */
export function cidrListError(text: string): string | null {
  for (const { line, value } of listEntries(text)) {
    if (value.includes(',')) {
      return `line ${line} (${value}): one address per line, not a comma-separated list`;
    }
    const invalid = validateCidr(value);
    if (invalid) return `line ${line} (${value}): ${invalid}`;
  }
  return null;
}

function entries(text: string): string[] {
  return listEntries(text).map((entry) => entry.value);
}

function trimmed(text: string): string {
  return text.trim();
}

function optionalId(text: string): number | null {
  const t = text.trim();
  return t === '' ? null : Number(t);
}

function modeOrAbsent(text: string): number | undefined {
  return parseOctalMode(text) ?? undefined;
}

/**
 * The fields whose wire value is not the form value itself. A converter
 * answering `undefined` means "nothing to send": an empty mode keeps the
 * stored one.
 *
 * String fields are trimmed and an empty one is sent as "", which the
 * server reads as "clear"; a `null` would read as "leave unchanged". The
 * secrets come back from the server as the `**REDACTED**` sentinel and
 * stay that way unless the operator edits them, so they are not sent.
 */
const WIRE: { [K in SettingsFormField]?: (value: SettingsForm[K]) => unknown } = {
  trusted_proxies: entries,
  proxy_protocol_trusted_cidrs: entries,
  waf_whitelist_ips: entries,
  connection_deny_cidrs: entries,
  connection_allow_cidrs: entries,
  automation_allowed_cidrs: entries,
  otlp_endpoint: trimmed,
  geoip_db_path: trimmed,
  asn_db_path: trimmed,
  syslog_endpoint: trimmed,
  syslog_tls_ca_pem: trimmed,
  syslog_tls_client_cert_pem: trimmed,
  syslog_tls_client_key_pem: trimmed,
  syslog_extra_sd: trimmed,
  otlp_logs_auth_header: trimmed,
  cert_export_dir: trimmed,
  management_cert_pem_path: trimmed,
  management_key_pem_path: trimmed,
  prometheus_scrape_token: trimmed,
  upgrade_signing_pubkey_path: trimmed,
  connection_limits_per_ip: (text) => (text.trim() === '' ? 0 : Number(text.trim())),
  cert_export_owner_uid: optionalId,
  cert_export_group_gid: optionalId,
  cert_export_file_mode: modeOrAbsent,
  cert_export_dir_mode: modeOrAbsent,
};

function wireValue<K extends SettingsFormField>(form: SettingsForm, field: K): unknown {
  const convert = WIRE[field] as ((value: SettingsForm[K]) => unknown) | undefined;
  return convert ? convert(form[field]) : form[field];
}

function sameWire(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * The write for `fields`: each one whose wire value differs from
 * `baseline`'s, and nothing else. `baseline` is the form of the
 * document the page last loaded or saved.
 */
export function settingsPatch(
  form: SettingsForm,
  baseline: SettingsForm,
  fields: readonly SettingsFormField[],
): UpdateSettingsRequest {
  const patch: Partial<Record<SettingsFormField, unknown>> = {};
  for (const field of fields) {
    const next = wireValue(form, field);
    if (next === undefined) continue;
    if (!sameWire(next, wireValue(baseline, field))) patch[field] = next;
  }
  return patch as UpdateSettingsRequest;
}

/** The fields of `fields` that a save would send. */
export function changedFields(
  form: SettingsForm,
  baseline: SettingsForm,
  fields: readonly SettingsFormField[],
): SettingsFormField[] {
  return Object.keys(settingsPatch(form, baseline, fields)) as SettingsFormField[];
}

/**
 * The form once the page holds a newer document: every field takes the
 * new value, except a field the operator edited and has not saved, which
 * keeps the edit. `taken` lists fields that take the new value even when
 * edited: the ones the save that produced `next` just wrote.
 */
export function rebaseForm(
  form: SettingsForm,
  previous: SettingsForm,
  next: SettingsForm,
  taken: readonly SettingsFormField[] = [],
): SettingsForm {
  const allFields = Object.keys(next) as SettingsFormField[];
  const rebased: SettingsForm = { ...next };
  for (const field of changedFields(form, previous, allFields)) {
    if (!taken.includes(field)) copyField(rebased, form, field);
  }
  return rebased;
}

function copyField<K extends SettingsFormField>(to: SettingsForm, from: SettingsForm, field: K): void {
  to[field] = from[field];
}

/** The schema answer, split into what each part of the page reads. */
export interface SettingsSchemaParts {
  fields: SettingsFieldBounds;
  /** Null when the server did not publish them. */
  builtinPresets: BuiltinSecurityPreset[] | null;
  /** Null when the server did not publish it. */
  nodeLocalFields: string[] | null;
}

function isFieldSchema(value: unknown): value is SettingsFieldSchema {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && 'type' in value;
}

export function splitSettingsSchema(schema: SettingsSchemaResponse): SettingsSchemaParts {
  const { builtin_security_presets, node_local_fields, ...rest } = schema;
  const fields: SettingsFieldBounds = {};
  for (const [name, value] of Object.entries(rest)) {
    if (isFieldSchema(value)) fields[name] = value;
  }
  return {
    fields,
    builtinPresets: builtin_security_presets ?? null,
    nodeLocalFields: node_local_fields ?? null,
  };
}
