import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';

import {
  ROUTE_DEFAULTS,
  formStateToUpdateRequest,
  validateRouteFormWithTab,
  type RouteFormState,
} from '../../lib/route-form';
import { GEOIP_MODE_LABELS } from '../../lib/proxy-wording';
import { reactive } from '../../test-reactive.svelte';
import ProtectionTab from './ProtectionTab.svelte';

function routeForm(overrides: Partial<RouteFormState> = {}): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, hostname: 'a.example.com', ...overrides });
}

function input(id: string): HTMLInputElement {
  const el = document.getElementById(id);
  if (!(el instanceof HTMLInputElement)) throw new Error(`no input #${id}`);
  return el;
}

describe('ProtectionTab number inputs keep the form text-typed', () => {
  // Svelte binds `type="number"` to a number, or `null` once cleared;
  // these fields are text, and the form helpers call `.trim()` on them.
  it.each([
    ['max-body', 'max_body_mb', '5'],
    ['waf-body-scan-max', 'waf_body_scan_max_mb', '2'],
    ['max-connections', 'max_connections', '100'],
    ['auto-ban-threshold', 'auto_ban_threshold', '3'],
  ] as const)('#%s stores %s as text and a cleared input as empty', async (id, field, typed) => {
    const form = routeForm();
    render(ProtectionTab, { props: { form } });
    await fireEvent.input(input(id), { target: { value: typed } });
    expect(form[field]).toBe(typed);
    expect(() => validateRouteFormWithTab(form)).not.toThrow();
    expect(() => formStateToUpdateRequest(form)).not.toThrow();
    await fireEvent.input(input(id), { target: { value: '' } });
    expect(form[field]).toBe('');
    expect(validateRouteFormWithTab(form).message).toBe('');
  });

  it('clears the token bucket back to empty, not null', async () => {
    const form = routeForm({ rate_limit_capacity: 10, rate_limit_refill_per_sec: 5 });
    render(ProtectionTab, { props: { form } });
    await fireEvent.input(input('rate-limit-capacity'), { target: { value: '' } });
    expect(form.rate_limit_capacity).toBe('');
  });

  it('says a required field is required when cleared, not that "null" is no integer', async () => {
    const form = routeForm();
    render(ProtectionTab, { props: { form } });
    await fireEvent.input(input('slowloris-threshold'), { target: { value: '' } });
    expect(await screen.findByText('value is required')).toBeInTheDocument();
    expect(screen.queryByText(/must be an integer/)).not.toBeInTheDocument();
  });
});

describe('ProtectionTab max connections copy', () => {
  it('says the limit is counted per process', () => {
    render(ProtectionTab, { props: { form: routeForm() } });
    const text = input('max-connections').parentElement?.textContent ?? '';
    expect(text).toContain('counted per process');
  });
});

describe('ProtectionTab auto-ban copy', () => {
  it('names the rate limit as the trigger, not the WAF', () => {
    render(ProtectionTab, { props: { form: routeForm() } });
    expect(screen.getByText(/keeps hitting this route's rate limit/)).toBeInTheDocument();
    expect(screen.queryByText(/WAF violations/)).not.toBeInTheDocument();
  });

  it('warns when a threshold is set without any rate limit', () => {
    render(ProtectionTab, { props: { form: routeForm({ auto_ban_threshold: '3' }) } });
    expect(screen.getByText('Auto-ban counts rate-limit refusals.')).toBeInTheDocument();
  });

  it('does not warn when the route has a rate limit', () => {
    render(ProtectionTab, {
      props: { form: routeForm({ auto_ban_threshold: '3', rate_limit_capacity: 10, rate_limit_refill_per_sec: 5 }) },
    });
    expect(screen.queryByText('Auto-ban counts rate-limit refusals.')).not.toBeInTheDocument();
  });
});

describe('ProtectionTab GeoIP mode', () => {
  it('offers every mode under the label the stream editor uses', () => {
    render(ProtectionTab, { props: { form: routeForm() } });
    const select = document.getElementById('geoip-mode');
    if (!(select instanceof HTMLSelectElement)) throw new Error('no select #geoip-mode');
    const offered = Array.from(select.options, (option) => [option.value, option.textContent?.trim()]);
    expect(offered).toEqual(Object.entries(GEOIP_MODE_LABELS));
  });
});
