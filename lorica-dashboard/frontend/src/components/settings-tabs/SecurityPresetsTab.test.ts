import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ComponentProps } from 'svelte';

import { api, type BuiltinSecurityPreset } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { toasts } from '../../lib/toast';
import { reactive } from '../../test-reactive.svelte';
import { settingsDocument } from '../../test-settings-fixtures';
import { SECURITY_PRESET_NAME_MAX_LEN } from '../../lib/name-bounds.generated';
import SecurityPresetsTab from './SecurityPresetsTab.svelte';

type TabProps = ComponentProps<typeof SecurityPresetsTab>;

const BUILTINS: BuiltinSecurityPreset[] = [
  {
    name: 'strict',
    headers: {
      'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
      'X-Frame-Options': 'DENY',
    },
  },
  { name: 'none', headers: {} },
];

function props(overrides: Partial<TabProps> = {}): TabProps {
  return {
    customPresets: reactive([{ name: 'api-strict', headers: { 'X-Frame-Options': 'DENY' } }]),
    builtinPresets: BUILTINS,
    expanded: true,
    toggleSection: vi.fn(),
    onSaved: vi.fn(),
    ...overrides,
  };
}

async function openCreate(name: string, headers: string): Promise<HTMLElement> {
  await fireEvent.click(screen.getByRole('button', { name: '+ New Preset' }));
  const dialog = screen.getByRole('dialog');
  await fireEvent.input(within(dialog).getByLabelText(/^Preset name/), { target: { value: name } });
  await fireEvent.input(within(dialog).getByLabelText(/^Headers/), { target: { value: headers } });
  return dialog;
}

beforeEach(() => {
  vi.restoreAllMocks();
  toasts.set([]);
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('SecurityPresetsTab preset name bound', () => {
  it('takes a name up to the bound the server publishes and refuses one longer', async () => {
    render(SecurityPresetsTab, { props: props() });
    const dialog = await openCreate('a'.repeat(SECURITY_PRESET_NAME_MAX_LEN + 1), 'X-Frame-Options=DENY');
    expect(within(dialog).getByText(`name must be <= ${SECURITY_PRESET_NAME_MAX_LEN} characters`)).toBeInTheDocument();
    await fireEvent.input(within(dialog).getByLabelText(/^Preset name/), {
      target: { value: 'a'.repeat(SECURITY_PRESET_NAME_MAX_LEN) },
    });
    expect(within(dialog).queryByText(/name must be <=/)).toBeNull();
  });
});

describe('SecurityPresetsTab built-in presets', () => {
  it('describes each built-in preset from the headers the server publishes', () => {
    render(SecurityPresetsTab, { props: props() });
    expect(
      screen.getByText('Strict-Transport-Security: max-age=31536000; includeSubDomains, X-Frame-Options: DENY'),
    ).toBeInTheDocument();
    expect(screen.getByText('No security headers added')).toBeInTheDocument();
  });

  it('says so when the server did not publish them', () => {
    render(SecurityPresetsTab, { props: props({ builtinPresets: null }) });
    expect(screen.getByText('The built-in presets could not be read from the server.')).toBeInTheDocument();
  });
});

describe('SecurityPresetsTab preset form', () => {
  it('refuses an invalid name without sending', async () => {
    const update = vi.spyOn(api, 'updateSettings');
    render(SecurityPresetsTab, { props: props() });
    const dialog = await openCreate('my preset!', 'X-Frame-Options=DENY');
    expect(within(dialog).getByRole('alert')).toHaveTextContent('may only contain');
    expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled();
    expect(update).not.toHaveBeenCalled();
  });

  it('refuses the name of a preset that already exists, built-in or custom', async () => {
    render(SecurityPresetsTab, { props: props() });
    const dialog = await openCreate('strict', 'X-Frame-Options=DENY');
    expect(within(dialog).getByRole('alert')).toHaveTextContent('a preset named strict already exists');
    await fireEvent.input(within(dialog).getByLabelText(/^Preset name/), { target: { value: 'api-strict' } });
    expect(within(dialog).getByRole('alert')).toHaveTextContent('a preset named api-strict already exists');
  });

  it('lets a stored custom preset that overrides a built-in be edited under its name', async () => {
    // Stored through the API or an import; the runtime lets it override
    // the built-in of that name, so the form must not lock it out.
    const update = vi.spyOn(api, 'updateSettings').mockResolvedValue({ data: settingsDocument() });
    render(SecurityPresetsTab, {
      props: props({ customPresets: reactive([{ name: 'strict', headers: { 'X-Frame-Options': 'DENY' } }]) }),
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Edit strict' }));
    const dialog = screen.getByRole('dialog');
    const name = within(dialog).getByLabelText(/^Preset name/);
    // Renaming it onto another built-in is still refused.
    await fireEvent.input(name, { target: { value: 'none' } });
    expect(within(dialog).getByRole('alert')).toHaveTextContent('a preset named none already exists');
    await fireEvent.input(name, { target: { value: 'strict' } });
    await fireEvent.input(within(dialog).getByLabelText(/^Headers/), { target: { value: 'X-Frame-Options=SAMEORIGIN' } });
    expect(within(dialog).queryByRole('alert')).toBeNull();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Update' }));
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][0]).toEqual({
      custom_security_presets: [{ name: 'strict', headers: { 'X-Frame-Options': 'SAMEORIGIN' } }],
    });
  });

  it('saves a valid preset and hands the answer to the page', async () => {
    const answer = settingsDocument({
      custom_security_presets: [
        { name: 'api-strict', headers: { 'X-Frame-Options': 'DENY' } },
        { name: 'web', headers: { 'X-Content-Type-Options': 'nosniff' } },
      ],
    });
    const update = vi.spyOn(api, 'updateSettings').mockResolvedValue({ data: answer });
    const onSaved = vi.fn();
    render(SecurityPresetsTab, { props: props({ onSaved }) });
    const dialog = await openCreate('web', 'X-Content-Type-Options=nosniff');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));

    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(answer));
    expect(update.mock.calls[0][0]).toEqual({ custom_security_presets: answer.custom_security_presets });
  });
});

describe('SecurityPresetsTab delete', () => {
  it('reports a refused delete instead of dropping it', async () => {
    vi.spyOn(api, 'updateSettings').mockResolvedValue({ error: { code: 'forbidden', message: 'not allowed here' } });
    render(SecurityPresetsTab, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: /^Delete / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() =>
      expect(get(toasts).some((t) => t.type === 'error' && t.message.includes('not allowed here'))).toBe(true),
    );
    expect(screen.getByText('api-strict')).toBeInTheDocument();
  });
});

describe('SecurityPresetsTab dialog semantics', () => {
  it('names the dialog after its title and moves focus into it', async () => {
    render(SecurityPresetsTab, { props: props() });
    await fireEvent.click(screen.getByRole('button', { name: '+ New Preset' }));
    const dialog = screen.getByRole('dialog', { name: 'New Security Header Preset' });
    expect(within(dialog).getByLabelText(/^Preset name/)).toHaveFocus();
  });
});
