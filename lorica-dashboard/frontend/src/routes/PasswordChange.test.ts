import { render, screen, waitFor, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

import { api, type MeResponse } from '../lib/api';
import { auth } from '../lib/auth';
import PasswordChange from './PasswordChange.svelte';

function me(mustChange: boolean, minLength = 14): MeResponse {
  return {
    username: 'admin',
    role: 'operator',
    session_expires_at: '2026-12-01T00:00:00Z',
    must_change_password: mustChange,
    password_policy: { min_length: minLength, max_length_bytes: 128, require_complexity: true },
  };
}

async function fill(current: string, next: string, confirm = next) {
  await fireEvent.input(screen.getByLabelText('Current password'), { target: { value: current } });
  await fireEvent.input(screen.getByLabelText('New password'), { target: { value: next } });
  await fireEvent.input(screen.getByLabelText('Confirm new password'), { target: { value: confirm } });
  await fireEvent.click(screen.getByRole('button', { name: 'Update password' }));
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'must_change_password' });
});

describe('the forced password change', () => {
  it('checks the policy the server serves, not a copy of it', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(true, 20) });
    const change = vi.spyOn(api, 'changePassword');
    render(PasswordChange);
    await waitFor(() => expect(screen.getByText(/At least 20 characters/)).toBeInTheDocument());
    await fill('bootstrap', 'Correct-Horse-42!');
    expect(screen.getByRole('alert')).toHaveTextContent('at least 20');
    expect(change).not.toHaveBeenCalled();
  });

  it('a wrong current password is shown on the form and keeps the screen', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(true) });
    vi.spyOn(api, 'changePassword').mockResolvedValue({
      error: { code: 'bad_request', message: 'bad request: current password is incorrect', status: 400 },
    });
    render(PasswordChange);
    await waitFor(() => expect(screen.getByText(/At least 14 characters/)).toBeInTheDocument());
    await fill('wrong', 'Correct-Horse-42!');
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('current password is incorrect'));
    expect(get(auth).status).toBe('must_change_password');
  });

  it('a change made restores the identity and role', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValueOnce({ data: me(true) }).mockResolvedValue({ data: me(false) });
    vi.spyOn(api, 'changePassword').mockResolvedValue({ data: { message: 'Password updated' } });
    render(PasswordChange);
    await waitFor(() => expect(screen.getByText(/At least 14 characters/)).toBeInTheDocument());
    await fill('bootstrap', 'Correct-Horse-42!');
    await waitFor(() =>
      expect(get(auth)).toEqual({ status: 'authenticated', username: 'admin', role: 'operator' }),
    );
  });

  it('offers a way out without changing it', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(true) });
    const logout = vi.spyOn(api, 'logout').mockResolvedValue({ data: undefined });
    render(PasswordChange);
    await fireEvent.click(screen.getByRole('button', { name: 'Sign out instead' }));
    await waitFor(() => expect(get(auth).status).toBe('unauthenticated'));
    expect(logout).toHaveBeenCalled();
  });
});
