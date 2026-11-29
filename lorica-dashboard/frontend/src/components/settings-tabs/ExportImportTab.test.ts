import { render, screen, waitFor, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import { get } from 'svelte/store';

import { api, type EntityDiff, type ImportDiffResponse } from '../../lib/api';
import { toasts } from '../../lib/toast';
import ExportImportTab, { changedDiffSections, diffHasChanges } from './ExportImportTab.svelte';

const NO_CHANGE = { added: [], modified: [], removed: [] };

function noChanges(): ImportDiffResponse {
  return {
    routes: NO_CHANGE,
    backends: NO_CHANGE,
    certificates: NO_CHANGE,
    route_backends: NO_CHANGE,
    streams: NO_CHANGE,
    stream_backends: NO_CHANGE,
    notification_configs: NO_CHANGE,
    user_preferences: NO_CHANGE,
    users: NO_CHANGE,
    global_settings: { changes: [] },
  };
}

function diffAddingOneCertificate(): ImportDiffResponse {
  return { ...noChanges(), certificates: { added: ['example.com'], modified: [], removed: [] } };
}

function renderTab() {
  const onReload = vi.fn().mockResolvedValue(undefined);
  const view = render(ExportImportTab, {
    props: { expanded: true, toggleSection: vi.fn(), onReload },
  });
  return { ...view, onReload };
}

async function pickFileAndPreview(container: HTMLElement): Promise<void> {
  const input = container.querySelector('input[type="file"]') as HTMLInputElement;
  const file = new File(['version = 1\n'], 'lorica-config.toml', { type: 'text/plain' });
  await fireEvent.change(input, { target: { files: [file] } });
  await waitFor(() => expect(screen.getByRole('button', { name: 'Preview Changes' })).toBeEnabled());
  await fireEvent.click(screen.getByRole('button', { name: 'Preview Changes' }));
}

/// Drives the tab through file pick, preview and apply, with the apply
/// answering `warnings`.
async function importWith(warnings: string[]): Promise<void> {
  vi.spyOn(api, 'importPreview').mockResolvedValue({ data: diffAddingOneCertificate() });
  vi.spyOn(api, 'importConfig').mockResolvedValue({
    data: { message: 'configuration imported successfully', warnings },
  });
  const onReload = vi.fn().mockResolvedValue(undefined);
  const { container } = render(ExportImportTab, {
    props: { expanded: true, toggleSection: vi.fn(), onReload },
  });

  const input = container.querySelector('input[type="file"]') as HTMLInputElement;
  const file = new File(['version = 1\n'], 'lorica-config.toml', { type: 'text/plain' });
  await fireEvent.change(input, { target: { files: [file] } });
  await waitFor(() => expect(screen.getByRole('button', { name: 'Preview Changes' })).toBeEnabled());

  await fireEvent.click(screen.getByRole('button', { name: 'Preview Changes' }));
  await fireEvent.click(await screen.findByRole('button', { name: 'Apply Import' }));

  await waitFor(() => expect(onReload).toHaveBeenCalledOnce());
  expect(get(toasts).some((t) => t.type === 'success' && t.message === 'Configuration imported.')).toBe(true);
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

describe('ExportImportTab stream imports', () => {
  it('previews and applies an import that only changes streams', async () => {
    // The 1.11.0 diff carries streams and their backends; a preview
    // that knew only the HTTP tables read such a file as "no changes"
    // and offered no Apply.
    vi.spyOn(api, 'importPreview').mockResolvedValue({
      data: {
        ...noChanges(),
        streams: { added: ['pg-primary (s1)'], modified: [], removed: [] },
        stream_backends: { added: ['s1 -> b1'], modified: [], removed: [] },
      },
    });
    const apply = vi.spyOn(api, 'importConfig').mockResolvedValue({
      data: { message: 'configuration imported successfully', warnings: [] },
    });
    const { container, onReload } = renderTab();
    await pickFileAndPreview(container);

    expect(await screen.findByText('+ pg-primary (s1)')).toBeInTheDocument();
    expect(screen.getByText('+ s1 -> b1')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Streams' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Stream backends' })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Apply Import' }));
    await waitFor(() => expect(apply).toHaveBeenCalledOnce());
    expect(onReload).toHaveBeenCalledOnce();
  });

  it('shows the fd budget warnings the preview answers', async () => {
    const warnings = ['node edge-2: fd budget not checked, the node did not report it'];
    vi.spyOn(api, 'importPreview').mockResolvedValue({
      data: { ...noChanges(), streams: { added: ['dns (s2)'], modified: [], removed: [] }, warnings },
    });
    const { container } = renderTab();
    await pickFileAndPreview(container);

    const block = await screen.findByTestId('import-preview-warnings');
    expect(Array.from(block.querySelectorAll('li')).map((li) => li.textContent)).toEqual(warnings);
  });

  it('reads every table of the answer, a table it has never heard of included', () => {
    const diff: ImportDiffResponse & { future_table: EntityDiff } = {
      ...noChanges(),
      future_table: { added: ['x'], modified: [], removed: [] },
    };
    expect(changedDiffSections(diff).map((section) => section.label)).toEqual(['Future table']);
    expect(diffHasChanges(diff)).toBe(true);
    expect(diffHasChanges(noChanges())).toBe(false);
  });
});

describe('ExportImportTab import warnings', () => {
  it('lists every warning next to the success message', async () => {
    const warnings = [
      'certificate example.com: AD CS authority absent on this node, imported as manual',
      'certificate api.example.com: AD CS authority absent on this node, imported as manual',
    ];
    await importWith(warnings);

    const alert = screen.getByRole('alert');
    const items = Array.from(alert.querySelectorAll('li')).map((li) => li.textContent);
    expect(items).toEqual(warnings);
  });

  it('shows no warning block when the import reports none', async () => {
    await importWith([]);

    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('ExportImportTab keyboard access', () => {
  it('lets the keyboard reach the import file input', () => {
    const { container } = renderTab();
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(input.style.display).not.toBe('none');
    input.focus();
    expect(input).toHaveFocus();
  });
});
