import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach, type MockInstance } from 'vitest';
import type { ComponentProps } from 'svelte';

import { api } from '../../lib/api';
import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { reactive } from '../../test-reactive.svelte';
import CertExportTab from './CertExportTab.svelte';

type TabProps = ComponentProps<typeof CertExportTab>;

function props(overrides: Partial<TabProps> = {}): TabProps {
  return {
    settingsForm: reactive({
      cert_export_enabled: true,
      cert_export_dir: '/var/lib/lorica/exported-certs',
      cert_export_owner_uid: '1001',
      cert_export_group_gid: '',
      cert_export_file_mode: '640',
      cert_export_dir_mode: '750',
    }),
    expanded: true,
    toggleSection: vi.fn(),
    onSave: vi.fn(),
    settingsSaving: false,
    settingsError: '',
    dirty: false,
    ...overrides,
  };
}

let listAcls: MockInstance<typeof api.listCertExportAcls>;

beforeEach(() => {
  vi.restoreAllMocks();
  vi.useFakeTimers();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  listAcls = vi.spyOn(api, 'listCertExportAcls').mockResolvedValue({ data: { acls: [] } });
  vi.spyOn(api, 'listCertExportOrphans').mockResolvedValue({ data: { enabled: true, orphans: [] } });
});

afterEach(() => {
  vi.useRealTimers();
  auth.set({ status: 'unauthenticated' });
  clusterStatus.set(null);
});

describe('CertExportTab ACL refresh', () => {
  it('reads nothing while collapsed', async () => {
    render(CertExportTab, { props: props({ expanded: false }) });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(listAcls).not.toHaveBeenCalled();
  });

  it('refreshes the ACLs while open, and stops once collapsed', async () => {
    const { rerender } = render(CertExportTab, { props: props() });
    await vi.advanceTimersByTimeAsync(0);
    expect(listAcls).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(listAcls).toHaveBeenCalledTimes(2);

    await rerender(props({ expanded: false }));
    await vi.advanceTimersByTimeAsync(90_000);
    expect(listAcls).toHaveBeenCalledTimes(2);
  });
});

describe('CertExportTab copy', () => {
  it('uses a documentation hostname, and a note for the standing warning', async () => {
    const { container } = render(CertExportTab, { props: props() });
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByLabelText('Hostname pattern')).toHaveAttribute('placeholder', '*.example.com');
    expect(container.querySelector('.settings-warning')).toHaveAttribute('role', 'note');
    expect(screen.queryByText(/disabled ;/)).not.toBeInTheDocument();
  });

  it('sends nothing for a field that fails its check', async () => {
    const onSave = vi.fn();
    render(CertExportTab, { props: props({ dirty: true, onSave }) });
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.input(screen.getByLabelText('Owner UID'), { target: { value: 'abc' } });
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled();
  });
});

describe('CertExportTab, the default modes', () => {
  it('states the modes the schema publishes, in octal, and none before it loads', () => {
    const mode = (value: number) => ({ type: 'integer' as const, min: 0, max: 0o777, default: value });
    const schema = { cert_export_file_mode: mode(0o604), cert_export_dir_mode: mode(0o711) };
    const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');
    const { unmount } = render(CertExportTab, { props: props({ schema }) });
    expect(text()).toContain('Default 604.');
    expect(text()).toContain('Default 711.');
    expect((document.getElementById('cert-export-file-mode') as HTMLInputElement).placeholder).toBe('604');
    unmount();
    render(CertExportTab, { props: props() });
    expect(text()).not.toMatch(/Default \d/);
  });
});
