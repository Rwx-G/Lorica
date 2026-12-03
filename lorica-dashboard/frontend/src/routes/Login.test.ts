import { render, screen, waitFor, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

import { api } from '../lib/api';
import { auth, loginErrorMessage } from '../lib/auth';
import Login from './Login.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'unauthenticated' });
});

async function signIn(username: string, password: string) {
  await fireEvent.input(screen.getByLabelText('Username'), { target: { value: username } });
  await fireEvent.input(screen.getByLabelText('Password'), { target: { value: password } });
  await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
}

describe('Login', () => {
  it('says the session expired when that is why it is shown', () => {
    auth.set({ status: 'unauthenticated', reason: 'expired' });
    render(Login);
    expect(screen.getByRole('status')).toHaveTextContent('Your session expired');
  });

  it('says nothing about expiry on a plain visit', () => {
    render(Login);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('shows a sentence, not the API error class, for wrong credentials', async () => {
    vi.spyOn(api, 'login').mockResolvedValue({
      error: { code: 'unauthorized', message: 'unauthorized: invalid credentials', status: 401 },
    });
    render(Login);
    await signIn('admin', 'nope');
    await waitFor(() => expect(screen.getByText('Invalid username or password.')).toBeInTheDocument());
    expect(screen.queryByText(/unauthorized:/)).not.toBeInTheDocument();
  });

  it('sends an account that owes a password change to the change screen', async () => {
    vi.spyOn(api, 'login').mockResolvedValue({
      data: { username: 'admin', role: 'super_admin', must_change_password: true, session_expires_at: 'x' },
    });
    render(Login);
    await signIn('admin', 'bootstrap');
    await waitFor(() => expect(get(auth).status).toBe('must_change_password'));
  });
});

describe('loginErrorMessage', () => {
  it('keeps any other refusal as the server wrote it', () => {
    expect(loginErrorMessage('network_error', 'Unable to reach the server.')).toBe('Unable to reach the server.');
    expect(loginErrorMessage('rate_limited', 'rate limited')).toContain('Too many attempts');
  });
});
