import { render, screen, waitFor, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api } from '../lib/api';
import { auth } from '../lib/auth';
import { clusterStatus, type ClusterStatus } from '../lib/cluster';
import Nav from './Nav.svelte';

function status(): ClusterStatus {
  return {
    role: 'standalone',
    build_version: '1.11.0',
    schema_version: 90,
    node_id: null,
    node_name: null,
    control_plane: null,
    connection_state: null,
    applied_config_generation: 0,
    applied_config_hash: '',
    break_glass_until: null,
    fleet: [],
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'viewer01', role: 'viewer' });
  clusterStatus.set(status());
});

describe('Nav', () => {
  it('shows the version this node runs', () => {
    render(Nav);
    expect(screen.getByText('v1.11.0')).toBeInTheDocument();
  });

  it('shows no version before the status is read', () => {
    clusterStatus.set(null);
    render(Nav);
    expect(screen.queryByText(/^v\d/)).not.toBeInTheDocument();
  });

  it('lets every role change its own password', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({
      data: {
        username: 'viewer01',
        role: 'viewer',
        session_expires_at: 'x',
        must_change_password: false,
        password_policy: { min_length: 8, max_length_bytes: 128, require_complexity: false },
      },
    });
    const change = vi
      .spyOn(api, 'changePassword')
      .mockResolvedValue({ data: { message: 'Password updated' } });
    render(Nav);
    expect(screen.getByText('viewer01')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('Change your password');
    await fireEvent.input(screen.getByLabelText('Current password'), { target: { value: 'old-password' } });
    await fireEvent.input(screen.getByLabelText('New password'), { target: { value: 'new-password' } });
    await fireEvent.input(screen.getByLabelText('Confirm new password'), { target: { value: 'new-password' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Update password' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(change).toHaveBeenCalledWith('old-password', 'new-password');
  });

  it('closes the dialog on Cancel without a request', async () => {
    vi.spyOn(api, 'getMe').mockResolvedValue({ error: { code: 'x', message: 'x' } });
    const change = vi.spyOn(api, 'changePassword');
    render(Nav);
    await fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(change).not.toHaveBeenCalled();
  });
});
