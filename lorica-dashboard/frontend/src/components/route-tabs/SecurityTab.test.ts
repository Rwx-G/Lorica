import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api } from '../../lib/api';
import {
  ROUTE_DEFAULTS,
  formStateToCreateRequest,
  formStateToUpdateRequest,
  type RouteFormState,
} from '../../lib/route-form';
import { reactive } from '../../test-reactive.svelte';
import SecurityTab from './SecurityTab.svelte';

const PEM = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';

function routeForm(): RouteFormState {
  return reactive({ ...ROUTE_DEFAULTS, mtls_ca_cert_pem: PEM });
}

function validated(warnings: string[]) {
  return vi.spyOn(api, 'validateMtlsPem').mockResolvedValue({
    data: { ca_count: 2, subjects: ['CN=Issuing A', 'CN=Root'], warnings },
  });
}

async function validate(): Promise<void> {
  render(SecurityTab, { props: { form: routeForm() } });
  await fireEvent.click(screen.getByRole('button', { name: 'Validate PEM' }));
  await screen.findByText(/2 CA certs parsed/);
}

beforeEach(() => {
  vi.restoreAllMocks();
});

describe('SecurityTab path matching', () => {
  it('binds the case-insensitive paths checkbox to the form and sends it', async () => {
    const form = routeForm();
    render(SecurityTab, { props: { form } });
    const box = screen.getByRole('checkbox', {
      name: 'Backend treats paths case-insensitively',
    }) as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(screen.getByText(/IIS, a case-insensitive file system/)).toBeInTheDocument();

    await fireEvent.click(box);
    expect(form.case_insensitive_paths).toBe(true);
    expect(formStateToUpdateRequest(form).case_insensitive_paths).toBe(true);
    expect(formStateToCreateRequest(form).case_insensitive_paths).toBe(true);

    await fireEvent.click(box);
    expect(formStateToUpdateRequest(form).case_insensitive_paths).toBe(false);
  });
});

describe('SecurityTab Validate PEM', () => {
  it('shows each trust warning the API returns', async () => {
    const warning = 'CN=Root is a self-signed root: every CA it signed is trusted on this route.';
    validated([warning]);
    await validate();
    const banner = screen.getByTestId('mtls-bundle-warnings');
    expect(banner).toHaveTextContent(warning);
    expect(banner).toHaveTextContent('The bundle is accepted as it is.');
  });

  it('shows no warning banner for a bundle the API has no warning about', async () => {
    validated([]);
    await validate();
    expect(screen.queryByTestId('mtls-bundle-warnings')).not.toBeInTheDocument();
  });
});

describe('SecurityTab audit fixes', () => {
  it('offers the built-in presets the API publishes, then the custom ones', () => {
    const form = reactive({ ...ROUTE_DEFAULTS, security_headers: 'moderate' });
    render(SecurityTab, {
      props: {
        form,
        builtinPresetNames: ['strict', 'moderate', 'none'],
        customPresets: [{ name: 'house', headers: {} }],
      },
    });
    const options = Array.from(
      (document.getElementById('security-headers') as HTMLSelectElement).options,
    ).map((o) => o.value);
    expect(options).toEqual(['strict', 'moderate', 'none', 'house']);
  });

  it('keeps the route preset selectable before the lists load', () => {
    const form = reactive({ ...ROUTE_DEFAULTS, security_headers: 'house' });
    render(SecurityTab, { props: { form } });
    const options = Array.from(
      (document.getElementById('security-headers') as HTMLSelectElement).options,
    ).map((o) => o.value);
    expect(options).toEqual(['house']);
  });

  it('flags a Basic auth username with no password', () => {
    render(SecurityTab, { props: { form: reactive({ ...ROUTE_DEFAULTS, basic_auth_username: 'alice' }) } });
    expect(screen.getByText(/A username needs a password/)).toBeInTheDocument();
  });

  it('does not flag a username whose password is stored', () => {
    render(SecurityTab, {
      props: { form: reactive({ ...ROUTE_DEFAULTS, basic_auth_username: 'alice', basic_auth_has_password: true }) },
    });
    expect(screen.queryByText(/A username needs a password/)).not.toBeInTheDocument();
  });

  it('binds the forward-auth verdict cache and sends it', async () => {
    const form = reactive({ ...ROUTE_DEFAULTS, forward_auth_address: 'http://auth.internal/verify' });
    render(SecurityTab, { props: { form } });
    const ttl = document.getElementById('fa-verdict-cache') as HTMLInputElement;
    await fireEvent.input(ttl, { target: { value: '15000' } });
    expect(form.forward_auth_verdict_cache_ttl_ms).toBe(15000);
    expect(formStateToUpdateRequest(form).forward_auth?.verdict_cache_ttl_ms).toBe(15000);
  });

  it('says an address in both IP lists is denied', () => {
    render(SecurityTab, { props: { form: reactive({ ...ROUTE_DEFAULTS }) } });
    expect(screen.getByText(/an address in both is denied/)).toBeInTheDocument();
  });
});

describe('SecurityTab Basic auth autocomplete', () => {
  it('does not let the browser autofill dashboard login credentials into Basic auth', () => {
    render(SecurityTab, { props: { form: routeForm() } });
    expect((document.getElementById('basic-auth-user') as HTMLInputElement).autocomplete).toBe('off');
    expect((document.getElementById('basic-auth-pass') as HTMLInputElement).autocomplete).toBe('new-password');
    expect((document.getElementById('basic-auth-user') as HTMLInputElement).name).toBe('route-basic-auth-username');
    expect((document.getElementById('basic-auth-pass') as HTMLInputElement).name).toBe('route-basic-auth-password');
  });
});
