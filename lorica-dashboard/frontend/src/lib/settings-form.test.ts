import { describe, it, expect } from 'vitest';

import {
  SETTINGS_FORM_SECTIONS,
  SETTINGS_FORM_SECTION_NAMES,
  changedFields,
  cidrListError,
  listEntries,
  rebaseForm,
  settingsPatch,
  settingsToForm,
  type SettingsFormField,
} from './settings-form';
import { settingsDocument } from '../test-settings-fixtures';

const allFields = Object.keys(settingsToForm(settingsDocument())) as SettingsFormField[];

describe('settings form sections', () => {
  it('give every form field to exactly one section', () => {
    const owners = new Map<SettingsFormField, string[]>();
    for (const section of SETTINGS_FORM_SECTION_NAMES) {
      for (const field of SETTINGS_FORM_SECTIONS[section]) {
        owners.set(field, [...(owners.get(field) ?? []), section]);
      }
    }
    for (const field of allFields) {
      expect(owners.get(field), field).toHaveLength(1);
    }
    expect([...owners.keys()].sort()).toEqual([...allFields].sort());
  });
});

describe('settingsToForm', () => {
  it('shows the stored value of each field the server always sends, never a default of its own', () => {
    const form = settingsToForm(
      settingsDocument({
        otlp_protocol: 'grpc',
        otlp_sampling_ratio: 0.42,
        syslog_transport: 'tcp',
        syslog_facility: 21,
        syslog_severity_waf: 2,
        syslog_stream_enabled: false,
        otlp_logs_capture_enabled: false,
        cert_export_file_mode: 0o600,
        cert_export_dir_mode: 0o700,
      }),
    );
    expect(form).toMatchObject({
      otlp_protocol: 'grpc',
      otlp_sampling_ratio: 0.42,
      syslog_transport: 'tcp',
      syslog_facility: 21,
      syslog_severity_waf: 2,
      syslog_stream_enabled: false,
      otlp_logs_capture_enabled: false,
      cert_export_file_mode: '600',
      cert_export_dir_mode: '700',
    });
  });
});

describe('settingsPatch', () => {
  it('sends nothing for a form nobody edited, in any section', () => {
    const baseline = settingsToForm(settingsDocument());
    for (const section of SETTINGS_FORM_SECTION_NAMES) {
      expect(settingsPatch({ ...baseline }, baseline, SETTINGS_FORM_SECTIONS[section]), section).toEqual({});
    }
  });

  it('sends the one field that changed, and none of another section', () => {
    // A save used to spread the whole response back: every section's
    // fields, the syslog TLS material and the security presets rode on
    // a log level change, reverting what anyone else had written.
    const baseline = settingsToForm(settingsDocument());
    const form = { ...baseline, log_level: 'debug', syslog_endpoint: 'other.example.com:514' };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.global)).toEqual({ log_level: 'debug' });
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.log_export)).toEqual({
      syslog_endpoint: 'other.example.com:514',
    });
  });

  it('saves the live transfer switch and its timeout with the global section (Story 12.16)', () => {
    const stored = settingsDocument();
    const baseline = settingsToForm(stored);
    expect(baseline.stream_transfer_on_upgrade).toBe(stored.stream_transfer_on_upgrade);
    expect(baseline.stream_transfer_timeout_ms).toBe(stored.stream_transfer_timeout_ms);
    const form = {
      ...baseline,
      stream_transfer_on_upgrade: !baseline.stream_transfer_on_upgrade,
      stream_transfer_timeout_ms: baseline.stream_transfer_timeout_ms + 1,
    };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.global)).toEqual({
      stream_transfer_on_upgrade: form.stream_transfer_on_upgrade,
      stream_transfer_timeout_ms: form.stream_transfer_timeout_ms,
    });
  });

  it('never carries the security presets, which no section holds', () => {
    const baseline = settingsToForm(settingsDocument());
    const form = { ...baseline, waf_ban_threshold: 9 };
    for (const section of SETTINGS_FORM_SECTION_NAMES) {
      expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS[section])).not.toHaveProperty(
        'custom_security_presets',
      );
    }
  });

  it('leaves a redacted secret out until it is edited, and sends an emptied one as a clear', () => {
    const baseline = settingsToForm(settingsDocument({ syslog_tls_client_key_pem: '**REDACTED**' }));
    expect(settingsPatch({ ...baseline }, baseline, SETTINGS_FORM_SECTIONS.log_export)).toEqual({});
    expect(
      settingsPatch({ ...baseline, syslog_tls_client_key_pem: '' }, baseline, SETTINGS_FORM_SECTIONS.log_export),
    ).toEqual({ syslog_tls_client_key_pem: '' });
  });

  it('sends a list one entry per line, trimmed', () => {
    const baseline = settingsToForm(settingsDocument());
    const form = { ...baseline, trusted_proxies: ' 10.0.0.0/8 \n\n192.0.2.10\n' };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.network)).toEqual({
      trusted_proxies: ['10.0.0.0/8', '192.0.2.10'],
    });
  });

  it('clears an owner UID and GID the operator emptied, with null', () => {
    const baseline = settingsToForm(
      settingsDocument({ cert_export_owner_uid: 1001, cert_export_group_gid: 2001 }),
    );
    const form = { ...baseline, cert_export_owner_uid: '', cert_export_group_gid: ' ' };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.cert_export)).toEqual({
      cert_export_owner_uid: null,
      cert_export_group_gid: null,
    });
  });

  it('sends an owner UID typed into an empty field as a number', () => {
    const baseline = settingsToForm(settingsDocument());
    const form = { ...baseline, cert_export_owner_uid: '1001' };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.cert_export)).toEqual({
      cert_export_owner_uid: 1001,
    });
  });

  it('sends a mode as its octal value, and keeps the stored one for an empty field', () => {
    const baseline = settingsToForm(settingsDocument());
    expect(
      settingsPatch({ ...baseline, cert_export_file_mode: '600' }, baseline, SETTINGS_FORM_SECTIONS.cert_export),
    ).toEqual({ cert_export_file_mode: 0o600 });
    expect(
      settingsPatch({ ...baseline, cert_export_file_mode: '' }, baseline, SETTINGS_FORM_SECTIONS.cert_export),
    ).toEqual({});
  });

  it('spells an emptied per-IP connection cap 0, which lifts it', () => {
    const baseline = settingsToForm(settingsDocument({ connection_limits_per_ip: 20 }));
    const form = { ...baseline, connection_limits_per_ip: '' };
    expect(settingsPatch(form, baseline, SETTINGS_FORM_SECTIONS.network)).toEqual({ connection_limits_per_ip: 0 });
  });
});

describe('rebaseForm', () => {
  it('keeps an unsaved edit and takes every other field from the newer document', () => {
    const previous = settingsToForm(settingsDocument());
    const form = { ...previous, log_level: 'debug' };
    const next = settingsToForm(settingsDocument({ waf_ban_threshold: 7, log_level: 'warn' }));
    const rebased = rebaseForm(form, previous, next);
    expect(rebased.log_level).toBe('debug');
    expect(rebased.waf_ban_threshold).toBe(7);
    expect(changedFields(rebased, next, allFields)).toEqual(['log_level']);
  });

  it('lets the fields a save wrote follow the answer', () => {
    const previous = settingsToForm(settingsDocument());
    const form = { ...previous, log_level: 'debug', waf_ban_threshold: 9 };
    const next = settingsToForm(settingsDocument({ log_level: 'debug' }));
    const rebased = rebaseForm(form, previous, next, SETTINGS_FORM_SECTIONS.global);
    expect(rebased.log_level).toBe('debug');
    expect(rebased.waf_ban_threshold).toBe(3);
  });
});

describe('address lists', () => {
  it('split on newlines only, numbering the lines as the textarea shows them', () => {
    expect(listEntries('10.0.0.0/8, 192.0.2.10\n\n 2001:db8::/32 ')).toEqual([
      { line: 1, value: '10.0.0.0/8, 192.0.2.10' },
      { line: 3, value: '2001:db8::/32' },
    ]);
  });

  it('refuse a comma-separated line, which the server would refuse as one address', () => {
    expect(cidrListError('10.0.0.0/8, 192.0.2.10')).toContain('line 1 (10.0.0.0/8, 192.0.2.10)');
    expect(cidrListError('10.0.0.0/8\n192.0.2.10')).toBeNull();
  });

  it('name the line of a malformed entry', () => {
    expect(cidrListError('10.0.0.0/8\n\nnot-a-cidr')).toContain('line 3 (not-a-cidr)');
  });
});
