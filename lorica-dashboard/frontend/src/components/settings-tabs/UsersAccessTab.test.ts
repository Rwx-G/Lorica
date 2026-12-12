import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ComponentProps } from 'svelte';

import { api, type UserResponse } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { USERNAME_MAX_LEN, USERNAME_MIN_LEN, USERNAME_PATTERN } from '../../lib/name-bounds.generated';
import { reactive } from '../../test-reactive.svelte';
import UsersAccessTab from './UsersAccessTab.svelte';

type TabProps = ComponentProps<typeof UsersAccessTab>;

function user(overrides: Partial<UserResponse> = {}): UserResponse {
  return {
    id: 'u-1',
    username: 'admin',
    role: 'super_admin',
    must_change_password: false,
    created_at: '2026-01-01T00:00:00Z',
    last_login_at: null,
    disabled: false,
    created_by: null,
    ...overrides,
  };
}

function props(overrides: Partial<TabProps> = {}): TabProps {
  return { expanded: true, toggleSection: vi.fn(), ...overrides };
}

async function submitNewUser(password: string): Promise<void> {
  if (screen.queryByLabelText('Username') === null) {
    await fireEvent.click(await screen.findByRole('button', { name: '+ New User' }));
  }
  await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'jdoe' } });
  await fireEvent.input(screen.getByLabelText('Initial password'), { target: { value: password } });
  await fireEvent.submit(screen.getByRole('button', { name: 'Create' }).closest('form') as HTMLFormElement);
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  vi.spyOn(api, 'listUsers').mockResolvedValue({
    data: [user(), user({ id: 'u-2', username: 'jdoe', role: 'operator' })],
  });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('UsersAccessTab password policy', () => {
  it('refuses a password shorter than the saved minimum, not a fixed 14', async () => {
    const create = vi.spyOn(api, 'createUser');
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 20, requireComplexity: false } }) });

    await submitNewUser('abcdefghijklmnop');
    expect(await screen.findByText('Password must be at least 20 characters')).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
    expect(screen.getAllByText('At least 20 characters.').length).toBeGreaterThan(0);
  });

  it('accepts a long password without character classes when complexity is off', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 8, requireComplexity: false } }) });

    await submitNewUser('onlylowercaseletters');
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
  });

  it('asks for the four character classes when complexity is on', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 8, requireComplexity: true } }) });

    await submitNewUser('abcdefgh');
    expect(await screen.findByText(/must contain an uppercase letter/)).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });

  it('leaves the check to the server when the policy could not be read', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props({ passwordPolicy: null }) });

    await submitNewUser('short');
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
  });

  it('edits the policy within the bounds the server publishes', async () => {
    const settingsForm = reactive({ password_min_length: 14, password_require_complexity: true });
    render(UsersAccessTab, {
      props: props({
        settingsForm,
        schema: { password_min_length: { type: 'integer', min: 8, max: 128 } },
        dirty: true,
      }),
    });

    const field = (await screen.findByLabelText('Minimum length (characters)')) as HTMLInputElement;
    expect(field.min).toBe('8');
    await fireEvent.input(field, { target: { value: '6' } });
    expect(field.parentElement?.querySelector('[role="alert"]')?.textContent).toContain('8..128');
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await fireEvent.input(field, { target: { value: '16' } });
    expect(settingsForm.password_min_length).toBe(16);
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled();
  });

  it('caps a new password at the byte ceiling the schema publishes, not a copy of it', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, {
      props: props({
        passwordPolicy: { minLength: 8, requireComplexity: false },
        schema: { password_min_length: { type: 'integer', min: 8, max: 20 } },
      }),
    });

    await submitNewUser('a'.repeat(21));
    expect(await screen.findByText('Password must not exceed 20 bytes')).toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
    await submitNewUser('a'.repeat(20));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
  });
});

describe('UsersAccessTab username bounds', () => {
  it('holds the username to the bounds and the pattern the server publishes', async () => {
    render(UsersAccessTab, { props: props() });
    await fireEvent.click(await screen.findByRole('button', { name: '+ New User' }));
    const field = screen.getByLabelText('Username') as HTMLInputElement;
    expect(field.minLength).toBe(USERNAME_MIN_LEN);
    expect(field.maxLength).toBe(USERNAME_MAX_LEN);
    expect(field.pattern).toBe(USERNAME_PATTERN);
    const hint = (field.parentElement?.textContent ?? '').replace(/\s+/g, ' ');
    expect(hint).toContain(`${USERNAME_MIN_LEN}-${USERNAME_MAX_LEN} chars`);
  });
});

describe('UsersAccessTab first sign-in password change', () => {
  it('asks a new account to change its password by default', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 8, requireComplexity: false } }) });
    await fireEvent.click(await screen.findByRole('button', { name: '+ New User' }));
    expect(screen.getByLabelText('Require a password change at first sign-in')).toBeChecked();

    await submitNewUser('onlylowercaseletters');
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith(expect.objectContaining({ must_change_password: true })),
    );
  });

  it('sends false when the box is cleared', async () => {
    const create = vi.spyOn(api, 'createUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 8, requireComplexity: false } }) });
    await fireEvent.click(await screen.findByRole('button', { name: '+ New User' }));
    await fireEvent.click(screen.getByLabelText('Require a password change at first sign-in'));

    await submitNewUser('onlylowercaseletters');
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith(expect.objectContaining({ must_change_password: false })),
    );
  });
});

describe('UsersAccessTab role changes', () => {
  it('does not let the signed-in admin change their own role', async () => {
    render(UsersAccessTab, { props: props() });
    expect(await screen.findByLabelText('Role of admin')).toBeDisabled();
    expect(screen.getByLabelText('Role of jdoe')).toBeEnabled();
  });

  it('does not offer the signed-in admin a Disable on their own row', async () => {
    render(UsersAccessTab, { props: props() });
    expect(await screen.findByRole('button', { name: 'Disable jdoe' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disable admin' })).toBeNull();
  });

  it('asks before changing a role, and keeps the stored one on cancel', async () => {
    const update = vi.spyOn(api, 'updateUser');
    render(UsersAccessTab, { props: props() });
    const select = (await screen.findByLabelText('Role of jdoe')) as HTMLSelectElement;
    await fireEvent.change(select, { target: { value: 'super_admin' } });

    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('jdoe becomes Super admin (was Operator)');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(update).not.toHaveBeenCalled();
    expect(select.value).toBe('operator');
  });

  it('changes the role once confirmed', async () => {
    const update = vi.spyOn(api, 'updateUser').mockResolvedValue({ data: user({ id: 'u-2', username: 'jdoe' }) });
    render(UsersAccessTab, { props: props() });
    await fireEvent.change(await screen.findByLabelText('Role of jdoe'), { target: { value: 'viewer' } });
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Change role' }));
    await waitFor(() => expect(update).toHaveBeenCalledWith('u-2', { role: 'viewer' }));
  });
});

describe('UsersAccessTab reset password dialog', () => {
  it('is a dialog named after its title, focused, and closed by Escape', async () => {
    render(UsersAccessTab, { props: props({ passwordPolicy: { minLength: 8, requireComplexity: false } }) });
    const resets = await screen.findAllByRole('button', { name: /^Reset the password of / });
    await fireEvent.click(resets[1]);

    const dialog = screen.getByRole('dialog', { name: 'Reset password for jdoe' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(within(dialog).getByLabelText('Temporary password')).toHaveFocus();
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
