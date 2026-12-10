import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { get } from 'svelte/store';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api, type UserPreferenceResponse } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { toasts } from '../../lib/toast';
import PreferencesTab from './PreferencesTab.svelte';

function preference(overrides: Partial<UserPreferenceResponse> = {}): UserPreferenceResponse {
  return {
    id: 'pref-1',
    preference_key: 'self_signed_cert',
    value: 'once',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function props(preferences: UserPreferenceResponse[]) {
  return {
    preferences,
    expanded: true,
    toggleSection: vi.fn(),
    onReload: vi.fn().mockResolvedValue(undefined),
  };
}

function errorToast(text: string): boolean {
  return get(toasts).some((t) => t.type === 'error' && t.message.includes(text));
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

describe('PreferencesTab outcomes', () => {
  it('reports a refused update, then shows the stored value again', async () => {
    vi.spyOn(api, 'updatePreference').mockResolvedValue({ error: { code: 'forbidden', message: 'not yours' } });
    const p = props([preference()]);
    render(PreferencesTab, { props: p });
    await fireEvent.change(screen.getByLabelText('Value of self_signed_cert'), { target: { value: 'always' } });

    await waitFor(() => expect(errorToast('not yours')).toBe(true));
    expect(p.onReload).toHaveBeenCalledOnce();
  });

  it('reports a refused delete and keeps the row', async () => {
    vi.spyOn(api, 'deletePreference').mockResolvedValue({ error: { code: 'internal', message: 'store busy' } });
    const p = props([preference()]);
    render(PreferencesTab, { props: p });
    await fireEvent.click(screen.getByRole('button', { name: /^Delete / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(errorToast('store busy')).toBe(true));
    expect(p.onReload).not.toHaveBeenCalled();
  });

  it('confirms a delete and reloads', async () => {
    vi.spyOn(api, 'deletePreference').mockResolvedValue({ data: { message: 'deleted' } });
    const p = props([preference()]);
    render(PreferencesTab, { props: p });
    await fireEvent.click(screen.getByRole('button', { name: /^Delete / }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(p.onReload).toHaveBeenCalledOnce());
    expect(get(toasts).some((t) => t.type === 'success')).toBe(true);
  });
});

describe('PreferencesTab toggles', () => {
  it('state whether they are on', async () => {
    render(PreferencesTab, { props: props([]) });
    const guide = screen.getByRole('button', { name: 'Show the getting started guide' });
    const pressed = guide.getAttribute('aria-pressed');
    await fireEvent.click(guide);
    expect(guide.getAttribute('aria-pressed')).not.toBe(pressed);

    await fireEvent.click(screen.getByRole('button', { name: 'Always' }));
    expect(screen.getByRole('button', { name: 'Always' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: 'Never' })).toHaveAttribute('aria-pressed', 'false');
  });
});

describe('PreferencesTab browser-local preferences', () => {
  it('says the two toggles are stored in this browser only', () => {
    render(PreferencesTab, { props: props([]) });
    expect(screen.getAllByText(/Stored in this browser only\./)).toHaveLength(2);
  });
});

describe('PreferencesTab without browser storage', () => {
  it('renders and toggles when storage is refused', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('denied', 'SecurityError');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('denied', 'SecurityError');
    });
    render(PreferencesTab, { props: props([]) });
    await fireEvent.click(screen.getByRole('button', { name: 'Always' }));
    expect(screen.getByRole('button', { name: 'Always' })).toHaveAttribute('aria-pressed', 'true');
  });
});
