import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { api } from '../lib/api';
import { auth } from '../lib/auth';
import { clusterStatus } from '../lib/cluster';
import { hash } from '../lib/router';
import Dashboard from './Dashboard.svelte';

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  vi.spyOn(api, 'getClusterStatus').mockResolvedValue({ error: { code: 'x', message: 'not under test' } });
  vi.spyOn(api, 'getStatus').mockResolvedValue({ error: { code: 'x', message: 'not under test' } });
});

afterEach(() => {
  hash.set('/');
  clusterStatus.set(null);
  auth.set({ status: 'unauthenticated' });
});

describe('Dashboard', () => {
  it('says an unknown address is not a page, not that it is unimplemented', async () => {
    hash.set('/no-such-page');
    render(Dashboard);
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Not Found' })).toBeInTheDocument());
    expect(screen.getByText(/No dashboard page has this address/)).toBeInTheDocument();
    expect(screen.queryByText(/not yet implemented/)).toBeNull();
  });
});
