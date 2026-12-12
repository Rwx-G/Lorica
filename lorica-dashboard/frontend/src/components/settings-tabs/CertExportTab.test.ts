import { render, screen, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach, type MockInstance } from 'vitest';
import type { ComponentProps } from 'svelte';

import { api, type CertExportReapplyResponse } from '../../lib/api';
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

describe('CertExportTab re-export summary', () => {
  const summary = (overrides: Partial<CertExportReapplyResponse> = {}): CertExportReapplyResponse => ({
    enabled: true,
    exported: 3,
    permissions_skipped: 0,
    failed: 0,
    skipped: 0,
    refused_directories: [],
    ...overrides,
  });
  const text = () => (document.body.textContent ?? '').replace(/\s+/g, ' ');

  async function reexport(answer: CertExportReapplyResponse): Promise<void> {
    vi.spyOn(api, 'reapplyCertExport').mockResolvedValue({ data: answer });
    render(CertExportTab, { props: props() });
    await vi.advanceTimersByTimeAsync(0);
    await fireEvent.click(screen.getByRole('button', { name: 'Re-export matching certificates now' }));
    await vi.advanceTimersByTimeAsync(0);
  }

  it('lists each refused directory with its owner, and points at the upgrade note', async () => {
    await reexport(
      summary({
        exported: 1,
        failed: 2,
        refused_directories: [
          { directory: 'api.example.com', owner_uid: 1002 },
          { directory: 'www.example.com', owner_uid: 0 },
        ],
      }),
    );
    expect(screen.getByRole('status')).toHaveTextContent('1 exported, 2 failed');
    const rows = screen.getAllByRole('row').map((row) => row.textContent?.replace(/\s+/g, ''));
    expect(rows).toContain('api.example.com1002');
    expect(rows).toContain('www.example.com0');
    expect(text()).toContain('upgrade note of T9');
    expect(text()).toContain('docs/security/cert-export-threat-model.md');
  });

  it('keeps the refused directories once the status message has gone', async () => {
    await reexport(summary({ failed: 1, refused_directories: [{ directory: 'api.example.com', owner_uid: 1002 }] }));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByText('api.example.com')).toBeInTheDocument();
  });

  it('states the certificates whose permissions were not applied, and does not call that a success', async () => {
    await reexport(summary({ permissions_skipped: 2 }));
    const status = screen.getByRole('status');
    expect(status).toHaveTextContent('3 exported, 2 with permissions not applied');
    expect(status).toHaveClass('settings-test-err');
    expect(text()).toContain('2 exported certificates keep an owner, a group or ACLs other than the settings say');
  });

  it('shows neither when the export went as configured', async () => {
    await reexport(summary());
    expect(screen.getByRole('status')).toHaveTextContent('3 exported');
    expect(screen.getByRole('status')).toHaveClass('settings-test-ok');
    expect(text()).not.toContain('Not exported:');
    expect(text()).not.toContain('other than the settings say');
  });
});
