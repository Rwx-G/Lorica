import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

import { api, type MeResponse } from './lib/api';
import { auth } from './lib/auth';
import { clusterStatus } from './lib/cluster';
import { THEME_PREFERENCE_KEY } from './lib/theme';
import App from './App.svelte';

// The dashboard's pages poll a dozen endpoints; what is under test here
// is which screen the shell picks, not what a page shows.
vi.mock('./routes/Dashboard.svelte', async () => ({ default: (await import('./test-stub.svelte')).default }));

const POLICY = { min_length: 14, max_length_bytes: 128, require_complexity: true };

function me(mustChange: boolean): MeResponse {
  return {
    username: 'admin',
    role: 'super_admin',
    session_expires_at: '2026-12-01T00:00:00Z',
    must_change_password: mustChange,
    password_policy: POLICY,
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
  document.documentElement.removeAttribute('data-theme');
  vi.spyOn(api, 'listPreferences').mockResolvedValue({ data: { preferences: [] } });
});

describe('the shell', () => {
  it('a refresh with a session that owes its password change lands on the change screen', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(true) });
    render(App);
    await waitFor(() =>
      expect(screen.getByText('You must change your password before continuing.')).toBeInTheDocument(),
    );
    expect(screen.queryByTestId('stub')).not.toBeInTheDocument();
    expect(get(auth).status).toBe('must_change_password');
  });

  it('a first visit, with no session to restore, signs in without saying a session expired', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        statusText: 'Unauthorized',
        json: () => Promise.resolve({ error: { code: 'unauthorized', message: 'unauthorized: no session' } }),
      }),
    );
    render(App);
    await waitFor(() => expect(screen.getByText('Sign in to your dashboard')).toBeInTheDocument());
    expect(screen.queryByText(/session expired/i)).not.toBeInTheDocument();
    vi.unstubAllGlobals();
  });

  it('a refresh with a live session restores the dashboard', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(false) });
    render(App);
    await waitFor(() => expect(screen.getByTestId('stub')).toBeInTheDocument());
  });

  it('applies the stored theme after an interactive sign-in, not only on a refresh', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({
      error: { code: 'unauthorized', message: 'no session', status: 401 },
    });
    vi.spyOn(api, 'listPreferences').mockResolvedValue({
      data: {
        preferences: [
          {
            id: 'p1',
            preference_key: THEME_PREFERENCE_KEY,
            value: 'never',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
      },
    });
    render(App);
    await waitFor(() => expect(screen.getByText('Sign in to your dashboard')).toBeInTheDocument());
    auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
    await waitFor(() => expect(document.documentElement.getAttribute('data-theme')).toBe('dark'));
  });

  it('signing out forgets the fleet state of the session', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ data: me(false) });
    render(App);
    await waitFor(() => expect(screen.getByTestId('stub')).toBeInTheDocument());
    clusterStatus.set({
      role: 'follower',
      build_version: '1.11.0',
      schema_version: 90,
      node_id: 'n1',
      node_name: 'edge-01',
      control_plane: 'cp.internal:9444',
      connection_state: 'connected',
      applied_config_generation: 1,
      applied_config_hash: 'h',
      break_glass_until: null,
      fleet: [],
    });
    auth.set({ status: 'unauthenticated' });
    await waitFor(() => expect(get(clusterStatus)).toBeNull());
  });
});
