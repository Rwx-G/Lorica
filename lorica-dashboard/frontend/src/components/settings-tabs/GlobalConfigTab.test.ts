import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ComponentProps } from 'svelte';

import GlobalConfigTab from './GlobalConfigTab.svelte';
import { HEALTH_PROBE_MIN_INTERVAL_S } from '../../lib/health-probe';
import { auth } from '../../lib/auth';
import { reactive } from '../../test-reactive.svelte';

// The settings forms are disabled for a session that cannot write them,
// so the tests that edit one sign in as the role that can.
beforeEach(() => {
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
});

type TabProps = ComponentProps<typeof GlobalConfigTab>;
type FormShape = TabProps['settingsForm'];

/// `settingsForm` is `$bindable`, so it has to arrive as a `$state`
/// proxy (see `test-reactive.svelte.ts`).
function form(overrides: Partial<FormShape> = {}): FormShape {
  return reactive({
    management_port: 9443,
    log_level: 'info',
    default_health_check_interval_s: 10,
    health_max_concurrent_probes: 32,
    cert_warning_days: 30,
    cert_critical_days: 7,
    max_global_connections: 0,
    flood_threshold_rps: 0,
    flood_strict_rps: 0,
    header_timeout_s: 10,
    downstream_idle_timeout_s: 75,
    worker_drain_timeout_s: 30,
    stream_listen_socket_cap: 2048,
    stream_transfer_on_upgrade: true,
    stream_transfer_timeout_ms: 1000,
    waf_ban_threshold: 3,
    waf_ban_duration_s: 3600,
    waf_body_scan_max_inflight_bytes: 268435456,
    access_log_retention: 100000,
    waf_event_retention: 100000,
    stream_access_log_retention: 100000,
    sla_purge_enabled: false,
    sla_purge_retention_days: 90,
    sla_purge_schedule: 'first_of_month',
    waf_whitelist_ips: '',
    max_active_probes: 50,
    loadtest_max_concurrency: 100,
    loadtest_max_duration_s: 60,
    loadtest_max_rps: 1000,
    management_cert_pem_path: '',
    management_key_pem_path: '',
    ...overrides,
  });
}

function props(overrides: Partial<TabProps> = {}): TabProps {
  return {
    settingsForm: form(),
    schema: {},
    expanded: true,
    toggleSection: vi.fn(),
    settingsSaving: false,
    settingsError: '',
    dirty: false,
    onSave: vi.fn(),
    ...overrides,
  };
}

/// Backlog #89: the settings the form could not write, and backlog #82's
/// idle timeout. Each label is paired with the key it edits, so a test
/// can say which one failed.
const ADDED_FIELDS: [string, keyof FormShape][] = [
  ['Flood strict rate (RPS per IP)', 'flood_strict_rps'],
  ['Header timeout (seconds)', 'header_timeout_s'],
  ['Idle connection timeout (seconds)', 'downstream_idle_timeout_s'],
  ['Max active probes', 'max_active_probes'],
  ['Load test concurrency ceiling', 'loadtest_max_concurrency'],
  ['Load test duration ceiling (seconds)', 'loadtest_max_duration_s'],
  ['Load test rate ceiling (RPS)', 'loadtest_max_rps'],
];

describe('GlobalConfigTab, the settings backlog #89 added', () => {
  it('shows each one, editable, with the stored value', () => {
    const settingsForm = form({
      flood_strict_rps: 40,
      header_timeout_s: 15,
      downstream_idle_timeout_s: 30,
      max_active_probes: 7,
      loadtest_max_concurrency: 250,
      loadtest_max_duration_s: 120,
      loadtest_max_rps: 5000,
    });
    render(GlobalConfigTab, { props: props({ settingsForm }) });
    for (const [label, key] of ADDED_FIELDS) {
      const field = screen.getByLabelText(label) as HTMLInputElement;
      expect(field.disabled, label).toBe(false);
      expect(field.value, label).toBe(String(settingsForm[key]));
    }
  });

  it('writes an edit back into the form', async () => {
    const settingsForm = form();
    render(GlobalConfigTab, { props: props({ settingsForm }) });
    await fireEvent.input(screen.getByLabelText('Max active probes'), { target: { value: '12' } });
    expect(settingsForm.max_active_probes).toBe(12);
  });

  it('takes every bound from the server schema', async () => {
    const schema = Object.fromEntries(
      ADDED_FIELDS.map(([, key]) => [key, { type: 'integer' as const, min: 2, max: 9 }]),
    );
    render(GlobalConfigTab, { props: props({ schema }) });
    for (const [label] of ADDED_FIELDS) {
      const field = screen.getByLabelText(label) as HTMLInputElement;
      expect(field.min, label).toBe('2');
      expect(field.max, label).toBe('9');
      await fireEvent.input(field, { target: { value: '10' } });
      const row = field.parentElement as HTMLElement;
      expect(row.querySelector('[role="alert"]')?.textContent, label).toContain('2..9');
      await fireEvent.input(field, { target: { value: '9' } });
      expect(row.querySelector('[role="alert"]'), label).toBeNull();
    }
  });

  it('refuses a strict flood rate at or above the threshold, and accepts 0', async () => {
    // The server's cross-field rule: strict is the tighter cap of the
    // two while both are set; 0 is "auto", half the threshold.
    render(GlobalConfigTab, {
      props: props({ settingsForm: form({ flood_threshold_rps: 100 }) }),
    });
    const strict = screen.getByLabelText('Flood strict rate (RPS per IP)');
    const row = strict.parentElement as HTMLElement;
    await fireEvent.input(strict, { target: { value: '100' } });
    expect(row.querySelector('[role="alert"]')?.textContent).toContain('below the flood detection threshold (100)');
    await fireEvent.input(strict, { target: { value: '99' } });
    expect(row.querySelector('[role="alert"]')).toBeNull();
    await fireEvent.input(strict, { target: { value: '0' } });
    expect(row.querySelector('[role="alert"]')).toBeNull();
  });

  it('re-weighs the strict rate when the threshold moves under it', async () => {
    render(GlobalConfigTab, {
      props: props({ settingsForm: form({ flood_threshold_rps: 100, flood_strict_rps: 60 }) }),
    });
    const row = screen.getByLabelText('Flood strict rate (RPS per IP)').parentElement as HTMLElement;
    await fireEvent.input(screen.getByLabelText('Flood detection threshold (RPS)'), {
      target: { value: '50' },
    });
    expect(row.querySelector('[role="alert"]')?.textContent).toContain('(50)');
  });

  it('holds no range of its own while the schema is not loaded, only an integer', async () => {
    // A range typed here would be a copy of the server's, wrong the day
    // the server's moves; the server's answer to the save names it.
    render(GlobalConfigTab, { props: props() });
    for (const [label] of ADDED_FIELDS) {
      const field = screen.getByLabelText(label) as HTMLInputElement;
      expect(field.min, label).toBe('');
      expect(field.max, label).toBe('');
      const row = field.parentElement as HTMLElement;
      await fireEvent.input(field, { target: { value: '2.5' } });
      expect(row.querySelector('[role="alert"]')?.textContent, label).toBe('value must be an integer');
      await fireEvent.input(field, { target: { value: '0' } });
      expect(row.querySelector('[role="alert"]'), label).toBeNull();
    }
  });

  it('takes the drain and socket cap bounds from the server schema', async () => {
    const schema = {
      worker_drain_timeout_s: { type: 'integer' as const, min: 1, max: 600 },
      stream_listen_socket_cap: { type: 'integer' as const, min: 1, max: 4096 },
    };
    const settingsForm = form({ worker_drain_timeout_s: 45, stream_listen_socket_cap: 512 });
    render(GlobalConfigTab, { props: props({ schema, settingsForm }) });
    const drain = screen.getByLabelText('Drain timeout (seconds)') as HTMLInputElement;
    expect(drain.value).toBe('45');
    expect(drain.max).toBe('600');
    expect((screen.getByLabelText('Stream listening socket cap') as HTMLInputElement).max).toBe('4096');
    await fireEvent.input(drain, { target: { value: '601' } });
    expect(drain.parentElement?.querySelector('[role="alert"]')?.textContent).toContain('1..600');
    await fireEvent.input(drain, { target: { value: '90' } });
    expect(settingsForm.worker_drain_timeout_s).toBe(90);
  });

  // A ceiling the schema does not state is none: the form must not
  // invent one that refuses a value the API stores.
  it.each([
    ['Certificate warning threshold (days)', 'cert_warning_days', 400],
    ['Max global connections', 'max_global_connections', 2_000_000],
    ['Flood detection threshold (RPS)', 'flood_threshold_rps', 2_000_000],
    ['WAF auto-ban threshold', 'waf_ban_threshold', 5000],
    ['Access log retention (entries)', 'access_log_retention', 200_000_000],
    ['WAF event retention (entries)', 'waf_event_retention', 200_000_000],
    ['Stream access log retention (entries)', 'stream_access_log_retention', 200_000_000],
  ])('accepts %s at %i when the schema states no ceiling', async (label, key, value) => {
    const schema = { [key]: { type: 'integer' as const, min: 0 } };
    for (const s of [schema, {}]) {
      const { unmount } = render(GlobalConfigTab, { props: props({ schema: s }) });
      const field = screen.getByLabelText(label) as HTMLInputElement;
      expect(field.max, label).toBe('');
      await fireEvent.input(field, { target: { value: String(value) } });
      expect((field.parentElement as HTMLElement).querySelector('[role="alert"]'), label).toBeNull();
      unmount();
    }
  });

  it('still holds a ceiling the schema publishes', async () => {
    const schema = { cert_warning_days: { type: 'integer' as const, min: 1, max: 90 } };
    render(GlobalConfigTab, { props: props({ schema }) });
    const field = screen.getByLabelText('Certificate warning threshold (days)') as HTMLInputElement;
    await fireEvent.input(field, { target: { value: '91' } });
    expect((field.parentElement as HTMLElement).querySelector('[role="alert"]')?.textContent).toContain('1..90');
  });

  it('states the WAF ban ceiling the schema publishes', () => {
    const schema = { waf_ban_duration_s: { type: 'integer' as const, min: 0, max: 2_592_000 } };
    render(GlobalConfigTab, { props: props({ schema }) });
    const row = screen.getByLabelText('WAF ban duration (seconds)').parentElement as HTMLElement;
    expect(row.textContent).toContain('max 30 days');
  });
});

describe('GlobalConfigTab, what the runtime does with each value', () => {
  function rowText(label: string | RegExp): string {
    const row = screen.getByLabelText(label).closest('.settings-form-row') as HTMLElement;
    return (row.textContent ?? '').replace(/\s+/g, ' ');
  }

  it('says the global connection limit is counted per process', () => {
    render(GlobalConfigTab, { props: props() });
    expect(rowText('Max global connections')).toContain('Counted per process: with workers, each worker allows this many');
  });

  it('says WAF auto-ban blocks are counted across workers, not per worker', () => {
    render(GlobalConfigTab, { props: props() });
    const text = rowText('WAF auto-ban threshold');
    expect(text).toContain('counted across all of them');
    expect(text).not.toContain('per worker');
  });

  it('says RUST_LOG pins the log filter', () => {
    render(GlobalConfigTab, { props: props() });
    expect(rowText(/^Log level/)).toContain('applies only once RUST_LOG is unset');
  });

  it('names the health checker floor on the probe interval', () => {
    render(GlobalConfigTab, { props: props() });
    expect(rowText('Default health check interval (seconds)')).toContain(
      `never probed more often than every ${HEALTH_PROBE_MIN_INTERVAL_S} seconds`,
    );
  });
});

describe('GlobalConfigTab, the stream access log retention (Story 12.9)', () => {
  it('edits its own setting, apart from the HTTP access log retention', async () => {
    const settingsForm = form({ access_log_retention: 100000, stream_access_log_retention: 5000 });
    render(GlobalConfigTab, { props: props({ settingsForm }) });
    const field = screen.getByLabelText('Stream access log retention (entries)') as HTMLInputElement;
    expect(field.disabled).toBe(false);
    expect(field.value).toBe('5000');
    await fireEvent.input(field, { target: { value: '0' } });
    expect(settingsForm.stream_access_log_retention).toBe(0);
    expect(settingsForm.access_log_retention).toBe(100000);
  });

  it('takes its floor from the server schema', async () => {
    const schema = { stream_access_log_retention: { type: 'integer' as const, min: 0 } };
    render(GlobalConfigTab, { props: props({ schema }) });
    const field = screen.getByLabelText('Stream access log retention (entries)') as HTMLInputElement;
    expect(field.min).toBe('0');
    await fireEvent.input(field, { target: { value: '-1' } });
    expect(field.parentElement?.querySelector('[role="alert"]')).not.toBeNull();
  });
});

describe('GlobalConfigTab, the live transfer settings (Story 12.16)', () => {
  const SWITCH = 'Transfer stream connections on a hot upgrade';
  const TIMEOUT = 'Transfer timeout (milliseconds)';

  function hint(label: string): string {
    const row = screen.getByLabelText(label).closest('.settings-form-row') as HTMLElement;
    return (row.textContent ?? '').replace(/\s+/g, ' ');
  }

  it('edits the switch and the timeout beside the drain timeout', async () => {
    const settingsForm = form({ stream_transfer_on_upgrade: true, stream_transfer_timeout_ms: 800 });
    render(GlobalConfigTab, { props: props({ settingsForm }) });
    const toggle = screen.getByLabelText(SWITCH) as HTMLInputElement;
    expect(toggle.checked).toBe(true);
    await fireEvent.click(toggle);
    expect(settingsForm.stream_transfer_on_upgrade).toBe(false);
    const timeout = screen.getByLabelText(TIMEOUT) as HTMLInputElement;
    expect(timeout.value).toBe('800');
    await fireEvent.input(timeout, { target: { value: '2500' } });
    expect(settingsForm.stream_transfer_timeout_ms).toBe(2500);
  });

  it('takes the timeout bounds and default from the server schema, and refuses a value past them', async () => {
    // Bounds no release ships, so a pass reads the schema and not a copy.
    const schema = {
      stream_transfer_timeout_ms: { type: 'integer' as const, min: 7, max: 70, default: 21 },
    };
    render(GlobalConfigTab, { props: props({ schema }) });
    const timeout = screen.getByLabelText(TIMEOUT) as HTMLInputElement;
    expect(timeout.min).toBe('7');
    expect(timeout.max).toBe('70');
    expect(hint(TIMEOUT)).toContain('default 21, 7 to 70');
    await fireEvent.input(timeout, { target: { value: '71' } });
    expect(timeout.parentElement?.querySelector('[role="alert"]')?.textContent).toContain('7..70');
    await fireEvent.input(timeout, { target: { value: '70' } });
    expect(timeout.parentElement?.querySelector('[role="alert"]')).toBeNull();
  });

  it('states no bound and no default before the schema loads', () => {
    render(GlobalConfigTab, { props: props() });
    const timeout = screen.getByLabelText(TIMEOUT) as HTMLInputElement;
    expect(timeout.max).toBe('');
    expect(hint(TIMEOUT)).not.toMatch(/default \d/);
    expect(hint(SWITCH)).not.toMatch(/by default/);
  });

  it.each([true, false])('states the switch default the schema publishes (%s)', (value) => {
    const schema = { stream_transfer_on_upgrade: { type: 'boolean' as const, default: value } };
    render(GlobalConfigTab, { props: props({ schema }) });
    expect(hint(SWITCH)).toContain(`(${value ? 'on' : 'off'} by default)`);
  });

  it('says what the switch leaves draining', () => {
    render(GlobalConfigTab, { props: props() });
    const text = hint(SWITCH);
    expect(text).toContain('terminates or originates TLS always drains');
    expect(text).toContain('Workers mode only');
  });
});

describe('GlobalConfigTab, the management TLS paths', () => {
  it('edits both paths and refuses a relative one', async () => {
    const settingsForm = form();
    render(GlobalConfigTab, { props: props({ settingsForm }) });
    const cert = screen.getByLabelText('Management TLS certificate path');
    await fireEvent.input(cert, { target: { value: 'certs/fullchain.pem' } });
    expect(cert.parentElement?.querySelector('[role="alert"]')).not.toBeNull();
    await fireEvent.input(cert, { target: { value: '/etc/lorica/management/fullchain.pem' } });
    expect(cert.parentElement?.querySelector('[role="alert"]')).toBeNull();
    expect(settingsForm.management_cert_pem_path).toBe('/etc/lorica/management/fullchain.pem');
  });

  it('says that one path alone leaves the self-signed certificate in use', async () => {
    render(GlobalConfigTab, { props: props({ settingsForm: form({ management_cert_pem_path: '/etc/c.pem' }) }) });
    expect(screen.getByText(/Only one of the two paths is set/)).toBeInTheDocument();
  });
});

describe('GlobalConfigTab, the defaults its hints state', () => {
  // Values no release ships, so a hint passing reads the schema and
  // not a copy of today's default.
  const DEFAULTS: [string, string, number, string][] = [
    ['Idle connection timeout (seconds)', 'downstream_idle_timeout_s', 41, 'default 41'],
    ['WAF auto-ban threshold', 'waf_ban_threshold', 7, 'default 7'],
    ['WAF ban duration (seconds)', 'waf_ban_duration_s', 1234, 'default 1234 s'],
    ['WAF body scan budget (bytes)', 'waf_body_scan_max_inflight_bytes', 3 * 1_048_576, 'default 3145728 = 3 MiB'],
    ['Drain timeout (seconds)', 'worker_drain_timeout_s', 17, 'default 17'],
    ['Stream listening socket cap', 'stream_listen_socket_cap', 999, 'default 999'],
    ['Transfer timeout (milliseconds)', 'stream_transfer_timeout_ms', 1234, 'default 1234'],
  ];

  function hint(label: string): string {
    const row = screen.getByLabelText(label).closest('.settings-form-row') as HTMLElement;
    return (row.textContent ?? '').replace(/\s+/g, ' ');
  }

  it('states each default the schema publishes', () => {
    const schema = Object.fromEntries(
      DEFAULTS.map(([, key, value]) => [key, { type: 'integer' as const, min: 0, max: 1_000_000_000, default: value }]),
    );
    render(GlobalConfigTab, { props: props({ schema }) });
    for (const [label, , , text] of DEFAULTS) {
      expect(hint(label), label).toContain(text);
    }
  });

  it('states no default before the schema loads', () => {
    render(GlobalConfigTab, { props: props() });
    for (const [label] of DEFAULTS) {
      expect(hint(label), label).not.toMatch(/default \d/);
    }
  });
});
