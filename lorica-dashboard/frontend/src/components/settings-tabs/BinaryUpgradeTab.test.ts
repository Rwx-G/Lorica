import { render, screen, waitFor, fireEvent, within } from '@testing-library/svelte';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { auth } from '../../lib/auth';
import { clusterStatus } from '../../lib/cluster';
import {
  api,
  PAIR_ABORTS,
  TRANSFER_DECISIONS,
  type DrainReport,
  type GenerationTransfer,
  type SystemResponse,
  type UpgradePreview,
  type UpgradePreviewStream,
  type UpgradeReport,
} from '../../lib/api';
import BinaryUpgradeTab from './BinaryUpgradeTab.svelte';
import { reactive } from '../../test-reactive.svelte';
import { stream as storedStream } from '../../test-stream-fixtures';

function stream(overrides: Partial<UpgradePreviewStream> = {}): UpgradePreviewStream {
  return {
    stream_id: 's-1',
    name: 'postgres',
    protocol: 'tcp',
    established: 3,
    on_upgrade: 'drain',
    transfer: 'stream_setting',
    transfer_eligible: 0,
    draining: 3,
    drains_on_upgrade: false,
    ...overrides,
  };
}

function generationTransfer(overrides: Partial<GenerationTransfer> = {}): GenerationTransfer {
  return {
    applied: true,
    skipped: null,
    timeout_ms: 1000,
    worker_pairs: 2,
    pairs_committed: 2,
    pairs_idle: 0,
    pairs_aborted: 0,
    pair_aborts: [],
    ...overrides,
  };
}

/** What a transfer that did not run reports. */
function skippedTransfer(skipped: GenerationTransfer['skipped']): GenerationTransfer {
  return generationTransfer({ applied: false, skipped, worker_pairs: 0, pairs_committed: 0 });
}

function drainReport(overrides: Partial<DrainReport> = {}): DrainReport {
  return {
    old_pid: 4100,
    new_pid: 4200,
    drain_timeout_s: 120,
    drain_secs: 2.5,
    end: 'idle',
    workers_unreported: 0,
    http_cut: 0,
    streams: {},
    transfer: generationTransfer(),
    ...overrides,
  };
}

function reportServed(answer: UpgradeReport) {
  return vi.spyOn(api, 'getUpgradeReport').mockResolvedValue({ data: answer });
}

function lastReport(overrides: Partial<DrainReport> = {}): UpgradeReport {
  return { last: { received_at: '2026-12-18T10:00:00Z', report: drainReport(overrides) } };
}

/** The cells of a table's body rows, whitespace collapsed. */
function bodyCells(table: HTMLElement): (string | undefined)[][] {
  return within(table)
    .getAllByRole('row')
    .slice(1)
    .map((row) =>
      within(row)
        .getAllByRole('cell')
        .map((cell) => cell.textContent?.replace(/\s+/g, ' ').trim()),
    );
}

function preview(overrides: Partial<UpgradePreview> = {}): UpgradePreview {
  return {
    drain_timeout_s: 120,
    handoff_available: true,
    previous_generation: null,
    streams: [],
    as_of: '2026-11-18T10:00:00Z',
    ...overrides,
  };
}

function served(answer: UpgradePreview) {
  return vi.spyOn(api, 'getUpgradePreview').mockResolvedValue({ data: answer });
}

/// Fill the form and open the confirm dialog, then wait for its preview.
async function openConfirm(): Promise<HTMLElement> {
  render(BinaryUpgradeTab, { props: { expanded: true, toggleSection: vi.fn() } });
  const binary = new File([new Uint8Array([1, 2, 3])], 'lorica');
  await fireEvent.change(screen.getByLabelText('Binary file'), { target: { files: [binary] } });
  await fireEvent.click(screen.getByLabelText('Paste hex'));
  await fireEvent.input(screen.getByLabelText('Signature (hex)'), {
    target: { value: 'f'.repeat(128) },
  });
  await fireEvent.click(screen.getByRole('button', { name: 'Verify & stage upgrade' }));
  const dialog = await screen.findByTestId('upgrade-confirm');
  await waitFor(() =>
    expect(within(dialog).queryByText(/Reading this node's open connections/)).not.toBeInTheDocument(),
  );
  return dialog;
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
  clusterStatus.set(null);
  vi.spyOn(api, 'getSystem').mockResolvedValue({
    data: { proxy: { version: '1.11.0', pid: 4100 } } as SystemResponse,
  });
  reportServed({ last: null });
  vi.spyOn(api, 'listStreams').mockResolvedValue({ data: { streams: [] } });
});

afterEach(() => {
  auth.set({ status: 'unauthenticated' });
});

describe('BinaryUpgradeTab confirm dialog', () => {
  it('loads the preview when it opens and states the delay the response gives', async () => {
    const read = served(preview({ drain_timeout_s: 120 }));
    const dialog = await openConfirm();
    expect(read).toHaveBeenCalledTimes(1);
    expect(within(dialog).getByTestId('upgrade-drain')).toHaveTextContent('120 seconds');
    expect(document.body).not.toHaveTextContent(/30 seconds/);
  });

  it('says what transfers and what drains, rather than that everything drains', async () => {
    served(preview({ streams: [stream({ transfer: 'transfer', on_upgrade: 'transfer' })] }));
    const dialog = await openConfirm();
    const drain = within(dialog).getByTestId('upgrade-drain');
    expect(drain).toHaveTextContent(/eligible for transfer are handed to the new process/);
    expect(drain).toHaveTextContent(/Every other open connection, HTTP included, drains/);
  });

  it('says every connection drains when the node switch is off', async () => {
    served(preview({ streams: [stream({ transfer: 'node_switch' })] }));
    const dialog = await openConfirm();
    const drain = within(dialog).getByTestId('upgrade-drain');
    expect(drain).toHaveTextContent(/Live transfer is off on this node/);
    expect(drain).not.toHaveTextContent(/handed to the new process/);
  });

  it('says an upgrade from or to a 1.11.x binary drains everything', async () => {
    served(preview());
    const dialog = await openConfirm();
    expect(within(dialog).getByTestId('upgrade-mixed-versions')).toHaveTextContent(
      /from or to a 1\.11\.x binary.*transfers nothing: every connection drains/,
    );
  });

  it('shows no streams table for an empty stream list', async () => {
    served(preview({ streams: [] }));
    const dialog = await openConfirm();
    expect(within(dialog).queryByTestId('upgrade-streams')).not.toBeInTheDocument();
  });

  it('lists the streams holding connections, their split and what the upgrade does to them', async () => {
    served(
      preview({
        drain_timeout_s: 300,
        streams: [
          stream({ stream_id: 's-1', name: 'postgres', established: 3, on_upgrade: 'drain' }),
          stream({
            stream_id: 's-2',
            name: 'dns',
            protocol: 'udp',
            established: 2,
            draining: 2,
            on_upgrade: 'relay_in_flight',
          }),
          stream({
            stream_id: 's-3',
            name: 'syslog',
            protocol: 'udp',
            established: 1,
            draining: 1,
            on_upgrade: 'close',
          }),
          stream({
            stream_id: 's-5',
            name: 'ssh',
            established: 4,
            transfer_eligible: 3,
            draining: 1,
            on_upgrade: 'transfer',
            transfer: 'transfer',
          }),
          stream({
            stream_id: 's-6',
            name: 'web',
            established: 2,
            draining: 2,
            transfer: 'not_eligible',
            drains_on_upgrade: true,
          }),
          stream({ stream_id: 's-4', name: 'idle-smtp', established: 0, draining: 0 }),
        ],
      }),
    );
    const dialog = await openConfirm();
    expect(bodyCells(within(dialog).getByTestId('upgrade-streams'))).toEqual([
      ['postgres TCP', '3', '0', '3', 'Served for up to 300 s, then closed', 'Transfer off for this stream'],
      ['dns UDP', '2', '0', '2', 'Owed responses relayed, then closed', 'Transfer off for this stream'],
      ['syslog UDP', '1', '0', '1', 'Closed at once', 'Transfer off for this stream'],
      [
        'ssh TCP',
        '4',
        '3',
        '1',
        'Handed to the new process; any it cannot take drain',
        'Transfer on for this node and stream',
      ],
      ['web TCP', '2', '0', '2', 'Served for up to 300 s, then closed', 'TLS on this stream: never transferred'],
    ]);
  });

  it('names a distinct deciding switch for every decision the server answers', async () => {
    served(
      preview({
        streams: TRANSFER_DECISIONS.map((transfer, i) => stream({ stream_id: `s-${i}`, name: transfer, transfer })),
      }),
    );
    const dialog = await openConfirm();
    const decided = bodyCells(within(dialog).getByTestId('upgrade-streams')).map((cells) => cells[5]);
    expect(decided).toHaveLength(TRANSFER_DECISIONS.length);
    expect(decided.every((label) => label !== undefined && label !== '')).toBe(true);
    expect(new Set(decided).size).toBe(TRANSFER_DECISIONS.length);
  });

  it('warns when a previous generation is still draining, and only then', async () => {
    served(preview({ previous_generation: { pid: 4242 } }));
    const dialog = await openConfirm();
    expect(within(dialog).getByTestId('upgrade-previous-generation')).toHaveTextContent('PID 4242');
  });

  it('has no previous-generation warning without one', async () => {
    served(preview());
    const dialog = await openConfirm();
    expect(within(dialog).queryByTestId('upgrade-previous-generation')).not.toBeInTheDocument();
  });

  it('says a single-process node only stages the binary', async () => {
    served(preview({ handoff_available: false }));
    const dialog = await openConfirm();
    expect(within(dialog).getByTestId('upgrade-staged-only')).toBeInTheDocument();
    expect(within(dialog).queryByTestId('upgrade-drain')).not.toBeInTheDocument();
    expect(within(dialog).queryByTestId('upgrade-mixed-versions')).not.toBeInTheDocument();
  });

  it('still lets the upgrade start when the preview cannot be read', async () => {
    vi.spyOn(api, 'getUpgradePreview').mockResolvedValue({
      error: { code: 'forbidden', message: 'requires super_admin role' },
    });
    const dialog = await openConfirm();
    expect(within(dialog).getByTestId('upgrade-preview-error')).toHaveTextContent('requires super_admin role');
    expect(within(dialog).getByRole('button', { name: 'Start upgrade' })).toBeEnabled();
  });
});

describe('BinaryUpgradeTab last upgrade report', () => {
  function renderTab() {
    render(BinaryUpgradeTab, { props: { expanded: true, toggleSection: vi.fn() } });
  }

  it('says there is no report yet when the server answers none', async () => {
    renderTab();
    expect(await screen.findByTestId('upgrade-report-none')).toHaveTextContent(/No upgrade report on this node yet/);
    expect(screen.queryByTestId('upgrade-report')).not.toBeInTheDocument();
  });

  it('shows per stream what was transferred, finished and closed, by name', async () => {
    reportServed(
      lastReport({
        streams: {
          'ssh-id': { closed: 1, finished: 2, transferred: 5, slot_overflow: 0 },
          'web-id': { closed: 3, finished: 0, transferred: 0, slot_overflow: 0 },
          'gone-id': { closed: 0, finished: 1, transferred: 0, slot_overflow: 4 },
        },
      }),
    );
    vi.spyOn(api, 'listStreams').mockResolvedValue({
      data: {
        streams: [storedStream({ id: 'ssh-id', name: 'ssh' }), storedStream({ id: 'web-id', name: 'web' })],
      },
    });
    renderTab();
    const table = await screen.findByTestId('upgrade-report-streams');
    expect(bodyCells(table)).toEqual([
      ['gone-id', '0', '1', '0', '4'],
      ['ssh', '5', '2', '1', '0'],
      ['web', '0', '0', '3', '0'],
    ]);
    expect(screen.getByTestId('upgrade-report')).toHaveTextContent('4100 to 4200');
    expect(screen.getByTestId('upgrade-report-transfer')).toHaveTextContent(/Live transfer ran/);
    expect(screen.getByTestId('upgrade-report-pairs')).toHaveTextContent('2 of 2 worker pairs committed.');
    expect(screen.queryByTestId('upgrade-report-pair-aborts')).not.toBeInTheDocument();
    expect(screen.getByTestId('upgrade-report-drain')).toHaveTextContent('ran out of traffic after 2.5 s');
  });

  it('still shows the counts by id when the stream list cannot be read', async () => {
    reportServed(
      lastReport({ streams: { 'ssh-id': { closed: 0, finished: 0, transferred: 2, slot_overflow: 0 } } }),
    );
    vi.spyOn(api, 'listStreams').mockResolvedValue({ error: { code: 'internal', message: 'boom' } });
    renderTab();
    expect(bodyCells(await screen.findByTestId('upgrade-report-streams'))).toEqual([['ssh-id', '2', '0', '0', '0']]);
  });

  it('says how many worker pairs committed, sat idle or aborted, and why each aborted', async () => {
    reportServed(
      lastReport({
        transfer: generationTransfer({
          worker_pairs: 6,
          pairs_committed: 2,
          pairs_idle: 1,
          pairs_aborted: 3,
          pair_aborts: [
            { reason: 'no_ready', pairs: 2 },
            { reason: 'no_answer', pairs: 1 },
          ],
        }),
      }),
    );
    renderTab();
    expect(await screen.findByTestId('upgrade-report-pairs')).toHaveTextContent(
      '2 of 6 worker pairs committed, 1 with nothing to hand over, 3 aborted.',
    );
    const reasons = within(screen.getByTestId('upgrade-report-pair-aborts')).getAllByRole('listitem');
    expect(reasons.map((li) => li.textContent)).toEqual([
      '2 aborted: the new worker did not say in time which items it takes',
      '1 aborted: the old worker did not answer in time, or its slot had no worker',
    ]);
  });

  it('says why in distinct words for every abort reason the server answers', async () => {
    reportServed(
      lastReport({
        transfer: generationTransfer({
          worker_pairs: PAIR_ABORTS.length,
          pairs_committed: 0,
          pairs_aborted: PAIR_ABORTS.length,
          pair_aborts: PAIR_ABORTS.map((reason) => ({ reason, pairs: 1 })),
        }),
      }),
    );
    renderTab();
    const list = await screen.findByTestId('upgrade-report-pair-aborts');
    const labels = within(list)
      .getAllByRole('listitem')
      .map((li) => (li.textContent ?? '').replace(/^1 aborted: /, ''));
    expect(labels).toHaveLength(PAIR_ABORTS.length);
    expect(labels.every((label) => label.trim() !== '' && !(PAIR_ABORTS as readonly string[]).includes(label))).toBe(true);
    expect(new Set(labels).size).toBe(PAIR_ABORTS.length);
  });

  it('shows no pair counts when the transfer did not run', async () => {
    reportServed(lastReport({ transfer: skippedTransfer('node_switch') }));
    renderTab();
    await screen.findByTestId('upgrade-report-transfer');
    expect(screen.queryByTestId('upgrade-report-pairs')).not.toBeInTheDocument();
  });

  it('names the switch that skipped the transfer', async () => {
    reportServed(lastReport({ transfer: skippedTransfer('node_switch') }));
    renderTab();
    expect(await screen.findByTestId('upgrade-report-transfer')).toHaveTextContent(
      /turned off on this node.*every connection drained/,
    );
  });

  it('says a new binary that took no channel drained everything', async () => {
    reportServed(lastReport({ transfer: skippedTransfer('not_pulled') }));
    renderTab();
    expect(await screen.findByTestId('upgrade-report-transfer')).toHaveTextContent(
      /took no transfer channel.*every connection drained/,
    );
  });

  it('says a report from a 1.11.x generation means everything drained', async () => {
    reportServed(lastReport({ transfer: null }));
    renderTab();
    expect(await screen.findByTestId('upgrade-report-transfer')).toHaveTextContent(
      /1\.11\.x release.*every connection drained/,
    );
  });

  it('says how the drain ended at its deadline and warns of unreported workers', async () => {
    reportServed(lastReport({ end: 'killed', drain_timeout_s: 60, workers_unreported: 2 }));
    renderTab();
    expect(await screen.findByTestId('upgrade-report-drain')).toHaveTextContent(
      'outlived the 60 s drain timeout and was killed',
    );
    expect(screen.getByTestId('upgrade-report-unreported')).toHaveTextContent('2 worker(s)');
    expect(screen.getByTestId('upgrade-report-no-streams')).toBeInTheDocument();
  });

  it('shows the error the report read answers', async () => {
    vi.spyOn(api, 'getUpgradeReport').mockResolvedValue({
      error: { code: 'internal', message: 'report unavailable' },
    });
    renderTab();
    expect(await screen.findByTestId('upgrade-report-error')).toHaveTextContent('report unavailable');
  });

  it('is neither read nor shown below SuperAdmin, the floor the server sets', async () => {
    auth.set({ status: 'authenticated', username: 'op', role: 'operator' });
    const read = reportServed(lastReport());
    renderTab();
    await screen.findByText('4100');
    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByText('Last upgrade')).not.toBeInTheDocument();
  });
});

describe('BinaryUpgradeTab signing key', () => {
  it('edits the verifying key path the upload is checked against', async () => {
    const settingsForm = reactive({ upgrade_signing_pubkey_path: '' });
    render(BinaryUpgradeTab, {
      props: { expanded: true, toggleSection: vi.fn(), settingsForm, dirty: true, onSave: vi.fn() },
    });
    const field = screen.getByLabelText('Verifying key path');
    await fireEvent.input(field, { target: { value: 'keys/upgrade.pub' } });
    expect(field.parentElement?.querySelector('[role="alert"]')).not.toBeNull();
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await fireEvent.input(field, { target: { value: '/etc/lorica/upgrade.pub' } });
    expect(settingsForm.upgrade_signing_pubkey_path).toBe('/etc/lorica/upgrade.pub');
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled();
  });

  it('points a refused upload at the field rather than at a configuration file', async () => {
    served(preview());
    vi.spyOn(api, 'uploadUpgradeBinary').mockResolvedValue({
      error: { code: 'bad_request', message: 'no upgrade signing key configured' },
    });
    const dialog = await openConfirm();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Start upgrade' }));
    expect(await screen.findByText(/Set the verifying key path under Signing key above/)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/in the Lorica\s+configuration/);
  });
});
