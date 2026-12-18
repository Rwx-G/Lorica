<script lang="ts">
  import { onMount } from 'svelte';
  import { get } from 'svelte/store';
  import { isSuperAdmin, isSuperAdminRole } from '../../lib/auth';
  import { validateAbsolutePath } from '../../lib/validators';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';
  import {
    api,
    isValidUpgradeSignatureHex,
    type DrainReport,
    type GenerationTransfer,
    type PairAbort,
    type ProxyInfo,
    type TransferDecision,
    type UpgradePolicy,
    type UpgradePreview,
    type UpgradeReport,
    type UpgradeStageResult,
  } from '../../lib/api';
  import { formatBytes, formatDateTime } from '../../lib/format';
  import Modal from '../Modal.svelte';

  /** The one global setting this section edits: the verifying key file. */
  interface SigningKeyForm {
    upgrade_signing_pubkey_path: string;
  }

  interface Props {
    expanded: boolean;
    toggleSection: () => void;
    /** The settings form, or null while the settings are not loaded. */
    settingsForm?: SigningKeyForm | null;
    settingsSaving?: boolean;
    settingsError?: string;
    dirty?: boolean;
    onSave?: () => void | Promise<void>;
  }

  let {
    expanded,
    toggleSection,
    settingsForm = $bindable(null),
    settingsSaving = false,
    settingsError = '',
    dirty = false,
    onSave = () => {},
  }: Props = $props();

  const keyPathErr = $derived(
    settingsForm ? validateAbsolutePath(settingsForm.upgrade_signing_pubkey_path) : null,
  );

  let proxy: ProxyInfo | null = $state(null);
  let proxyError = $state('');

  type SignatureMode = 'file' | 'paste';
  let signatureMode: SignatureMode = $state('file');
  let binaryFile: File | null = $state(null);
  let signatureFile: File | null = $state(null);
  let signatureHex = $state('');

  let uploading = $state(false);
  let confirming = $state(false);
  let result: UpgradeStageResult | null = $state(null);
  let uploadError = $state('');
  let noSigningKey = $state(false);

  async function loadProxy() {
    const res = await api.getSystem();
    if (res.error) {
      proxyError = res.error.message;
    } else if (res.data) {
      proxy = res.data.proxy;
      proxyError = '';
    }
  }

  // The last upgrade's report (Story 12.16), SuperAdmin like the preview.
  // A read: a follower serves it too, so the role alone gates it.
  let report = $state<UpgradeReport | null>(null);
  let reportError = $state('');
  // Stream names by id; the report carries ids only. A stream deleted
  // since, or a list that could not be read, shows its id.
  let streamNames = $state(new Map<string, string>());

  async function loadReport() {
    const [answer, streams] = await Promise.all([api.getUpgradeReport(), api.listStreams()]);
    if (streams.data) {
      streamNames = new Map(streams.data.streams.map((s) => [s.id, s.name]));
    }
    if (answer.error) {
      reportError = answer.error.message;
    } else if (answer.data) {
      report = answer.data;
      reportError = '';
    }
  }

  onMount(() => {
    void loadProxy();
    if (get(isSuperAdminRole)) void loadReport();
  });

  function drainEndLabel(drain: DrainReport): string {
    switch (drain.end) {
      case 'idle':
        return `Every worker ran out of traffic after ${drain.drain_secs.toFixed(1)} s`;
      case 'deadline':
        return `Reached the ${drain.drain_timeout_s} s drain timeout; what was left was closed`;
      case 'killed':
        return `A worker outlived the ${drain.drain_timeout_s} s drain timeout and was killed`;
    }
  }

  function transferSummary(transfer: GenerationTransfer | null): string {
    if (transfer === null) {
      return 'No live transfer: the previous binary was a 1.11.x release, which has none, so every connection drained.';
    }
    if (transfer.applied) {
      return 'Live transfer ran: each committed worker pair handed its eligible stream connections and sessions to this process. A stream with TLS or with transfer turned off kept draining, and so did everything an aborted pair held; the Transferred counts say what crossed.';
    }
    switch (transfer.skipped) {
      case 'node_switch':
        return 'No live transfer: it was turned off on this node (Settings), so every connection drained.';
      case 'not_pulled':
        return 'No live transfer: the new binary took no transfer channel (a 1.11.x release, or another worker count), so every connection drained.';
      case null:
        return 'No live transfer: every connection drained.';
    }
  }

  function pairsLabel(transfer: GenerationTransfer): string {
    let label = `${transfer.pairs_committed} of ${transfer.worker_pairs} worker pairs committed`;
    if (transfer.pairs_idle > 0) label += `, ${transfer.pairs_idle} with nothing to hand over`;
    if (transfer.pairs_aborted > 0) label += `, ${transfer.pairs_aborted} aborted`;
    return label;
  }

  function pairAbortLabel(reason: PairAbort): string {
    switch (reason) {
      case 'no_peer':
        return 'the new worker never said hello, or spoke another version of the transfer';
      case 'send_failed':
        return 'a connection, a session or the end of the batch could not be sent in time';
      case 'no_ready':
        return 'the new worker did not say in time which items it takes';
      case 'ready_mismatch':
        return 'the new worker answered for another number of items than were sent';
      case 'not_committed':
        return 'the commit did not complete: it could not be sent, or the new worker never confirmed it';
      case 'too_many_kept':
        return 'more UDP sessions to keep on the old process than one transfer can declare';
      case 'violation':
        return 'the new worker broke the transfer protocol';
      case 'not_run':
        return 'the old worker did not run it: it was already stopping, or its run failed';
      case 'no_answer':
        return 'the old worker did not answer in time, or its slot had no worker';
    }
  }

  let reportStreams = $derived(
    report?.last
      ? Object.entries(report.last.report.streams)
          .map(([id, counts]) => ({ id, name: streamNames.get(id) ?? id, ...counts }))
          .sort((a, b) => a.name.localeCompare(b.name))
      : [],
  );

  function onBinaryChange(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    binaryFile = input.files?.[0] ?? null;
  }

  function onSignatureFileChange(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    signatureFile = input.files?.[0] ?? null;
  }

  let signatureReady = $derived(
    signatureMode === 'file'
      ? signatureFile !== null
      : isValidUpgradeSignatureHex(signatureHex),
  );

  let canSubmit = $derived(binaryFile !== null && signatureReady && !uploading);

  // The node's upgrade preview, read each time the confirm dialog opens
  // (Story 12.11 D-f).
  let preview = $state<UpgradePreview | null>(null);
  let previewLoading = $state(false);
  let previewError = $state('');
  // A preview answered after its dialog closed, or after a newer one
  // opened, is dropped.
  let previewRequest = 0;

  let openStreams = $derived(preview ? preview.streams.filter((s) => s.established > 0) : []);
  // The node switch is not in the preview on its own: every stream of a
  // node that hands off carries it as its deciding switch when it is off.
  let nodeTransferOff = $derived(preview ? preview.streams.some((s) => s.transfer === 'node_switch') : false);

  function decidedByLabel(decision: TransferDecision): string {
    switch (decision) {
      case 'transfer':
        return 'Transfer on for this node and stream';
      case 'single_process':
        return 'Single-process mode: no new process to hand over to';
      case 'node_switch':
        return 'Transfer off on this node';
      case 'not_eligible':
        return 'TLS on this stream: never transferred';
      case 'stream_setting':
        return 'Transfer off for this stream';
    }
  }

  function onUpgradeLabel(policy: UpgradePolicy, drainS: number): string {
    switch (policy) {
      case 'transfer':
        return 'Handed to the new process; any it cannot take drain';
      case 'drain':
        return `Served for up to ${drainS} s, then closed`;
      case 'relay_in_flight':
        return 'Owed responses relayed, then closed';
      case 'close':
        return 'Closed at once';
    }
  }

  async function loadPreview() {
    const request = ++previewRequest;
    preview = null;
    previewError = '';
    previewLoading = true;
    const res = await api.getUpgradePreview();
    if (request !== previewRequest) return;
    if (res.error) {
      previewError = res.error.message;
    } else if (res.data) {
      preview = res.data;
    }
    previewLoading = false;
  }

  function requestUpgrade() {
    if (!canSubmit) return;
    confirming = true;
    void loadPreview();
  }

  async function confirmUpgrade() {
    confirming = false;
    previewRequest++;
    if (binaryFile === null) return;
    uploading = true;
    result = null;
    uploadError = '';
    noSigningKey = false;

    const signature: File | string =
      signatureMode === 'file' ? signatureFile! : signatureHex.trim();
    const res = await api.uploadUpgradeBinary(binaryFile, signature);

    if (res.error) {
      uploadError = res.error.message;
      noSigningKey = res.error.message
        .toLowerCase()
        .includes('no upgrade signing key configured');
    } else if (res.data) {
      result = res.data;
      // Refresh so the pid/version reflect the post-handoff process
      // once the supervisor finishes the swap.
      void loadProxy();
    }
    uploading = false;
  }

  function cancelUpgrade() {
    confirming = false;
    previewRequest++;
  }
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Binary upgrade</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">
        Upload a new, signed <code>lorica</code> executable to upgrade in
        place with no downtime. The server verifies the detached Ed25519
        signature against the configured signing key before staging the
        binary, then hands off to the supervisor: the replacement process
        takes over the listening sockets, the old one hands it the stream
        connections and sessions eligible for live transfer, and drains the
        rest of its open connections for up to the drain timeout (Settings).
        An upgrade from or to a 1.11.x binary transfers nothing: everything
        drains. The confirmation shows this node's delay and, per stream
        holding connections, what transfers and what drains.
      </p>

      {#if $isSuperAdminRole}
        <h3 class="settings-subheading">Last upgrade</h3>
        {#if reportError}
          <div class="settings-form-error" data-testid="upgrade-report-error">{reportError}</div>
        {:else if report === null}
          <p class="loading">Loading the last upgrade report...</p>
        {:else if report.last === null}
          <p class="hint" data-testid="upgrade-report-none">
            No upgrade report on this node yet. A hot upgrade's report
            arrives once the process it replaced has finished draining, and
            it is kept in memory: a restart of this process forgets it.
          </p>
        {:else}
          {@const last = report.last}
          <div class="running-info" data-testid="upgrade-report">
            <div><span class="info-label">Received</span><span class="info-value">{formatDateTime(last.received_at)}</span></div>
            <div><span class="info-label">PID</span><span class="info-value">{last.report.old_pid} to {last.report.new_pid}</span></div>
            <div><span class="info-label">HTTP requests cut</span><span class="info-value">{last.report.http_cut}</span></div>
          </div>
          <p class="hint" data-testid="upgrade-report-drain">{drainEndLabel(last.report)}.</p>
          <p class="hint" data-testid="upgrade-report-transfer">{transferSummary(last.report.transfer)}</p>
          {#if last.report.transfer !== null && last.report.transfer.applied}
            {@const transfer = last.report.transfer}
            <p class="hint" data-testid="upgrade-report-pairs">{pairsLabel(transfer)}.</p>
            {#if transfer.pair_aborts.length > 0}
              <ul class="pair-aborts" data-testid="upgrade-report-pair-aborts">
                {#each transfer.pair_aborts as aborts (aborts.reason)}
                  <li>{aborts.pairs} aborted: {pairAbortLabel(aborts.reason)}</li>
                {/each}
              </ul>
            {/if}
          {/if}
          {#if last.report.workers_unreported > 0}
            <p class="upgrade-warning" role="note" data-testid="upgrade-report-unreported">
              {last.report.workers_unreported} worker(s) sent no end of
              report (killed, crashed, or their channel was full): the
              counts below hold only what they sent.
            </p>
          {/if}
          {#if reportStreams.length > 0}
            <div class="table-wrapper">
              <table data-testid="upgrade-report-streams">
                <thead>
                  <tr>
                    <th>Stream</th>
                    <th>Transferred</th>
                    <th>Finished while draining</th>
                    <th>Closed by the upgrade</th>
                    <th>Datagrams lost to a full slot</th>
                  </tr>
                </thead>
                <tbody>
                  {#each reportStreams as row (row.id)}
                    <tr>
                      <td>{row.name}</td>
                      <td>{row.transferred}</td>
                      <td>{row.finished}</td>
                      <td>{row.closed}</td>
                      <td>{row.slot_overflow}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {:else}
            <p class="hint" data-testid="upgrade-report-no-streams">
              That upgrade drained or transferred no stream connection or session.
            </p>
          {/if}
        {/if}
      {/if}

      <h3 class="settings-subheading">Running version</h3>
      {#if proxyError}
        <div class="settings-form-error">{proxyError}</div>
      {:else if proxy}
        <div class="running-info">
          <div><span class="info-label">Version</span><span class="info-value">{proxy.version}</span></div>
          <div><span class="info-label">PID</span><span class="info-value">{proxy.pid}</span></div>
        </div>
      {:else}
        <p class="loading">Loading the upgrade status...</p>
      {/if}

      {#if settingsForm}
        <h3 class="settings-subheading">Signing key</h3>
        {#if $settingsReadOnlyReason}
          <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
        {/if}
        <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
          <legend class="sr-only">Signing key</legend>
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="upgrade-signing-key">Verifying key path</label>
            <ScopeBadge field="upgrade_signing_pubkey_path" />
          </div>
          <input
            id="upgrade-signing-key"
            type="text"
            bind:value={settingsForm.upgrade_signing_pubkey_path}
            placeholder="/etc/lorica/upgrade-signing.pub"
            autocomplete="off"
            spellcheck="false"
          />
          {#if keyPathErr}<span class="field-error" role="alert">{keyPathErr}</span>{/if}
          <span class="hint">
            Absolute path to the file holding the 64-hex-character Ed25519
            verifying key every uploaded binary is checked against. Empty
            disables hot binary upgrade: every upload is refused.
          </span>
        </div>
        </fieldset>
        <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={keyPathErr !== null} {onSave} />
      {/if}

      {#if $isSuperAdmin}
      <h3 class="settings-subheading">New binary</h3>
      <div class="settings-form-row">
        <label for="upgrade-binary">Binary file</label>
        <input id="upgrade-binary" type="file" onchange={onBinaryChange} />
        <span class="hint">The new <code>lorica</code> executable.</span>
      </div>

      <h3 class="settings-subheading">Signature</h3>
      <div class="settings-form-row">
        <div class="mode-toggle" role="radiogroup" aria-label="Signature input mode">
          <label>
            <input type="radio" name="sig-mode" value="file" bind:group={signatureMode} />
            Upload .sig file
          </label>
          <label>
            <input type="radio" name="sig-mode" value="paste" bind:group={signatureMode} />
            Paste hex
          </label>
        </div>
      </div>

      {#if signatureMode === 'file'}
        <div class="settings-form-row">
          <label for="upgrade-signature-file">Signature file</label>
          <input id="upgrade-signature-file" type="file" accept=".sig,.txt" onchange={onSignatureFileChange} />
          <span class="hint">Detached Ed25519 signature (128 hex chars).</span>
        </div>
      {:else}
        <div class="settings-form-row">
          <label for="upgrade-signature-hex">Signature (hex)</label>
          <textarea
            id="upgrade-signature-hex"
            rows="2"
            bind:value={signatureHex}
            placeholder="128 hex characters"
            autocomplete="off"
            spellcheck="false"
          ></textarea>
          {#if signatureHex.trim() !== '' && !signatureReady}
            <span class="field-error" role="alert">
              Expected exactly 128 hex characters (64-byte Ed25519 signature).
            </span>
          {/if}
        </div>
      {/if}

      {#if uploadError}
        <div class="settings-form-error">
          {uploadError}
          {#if noSigningKey}
            <p class="key-hint">
              Set the verifying key path under Signing key above and save it,
              then stage the upgrade again.
            </p>
          {/if}
        </div>
      {/if}

      {#if result}
        <div class="stage-success" role="status">
          <strong>Binary verified and staged.</strong>
          <div><span class="info-label">SHA-256</span><span class="info-value mono">{result.sha256}</span></div>
          <div><span class="info-label">Size</span><span class="info-value">{formatBytes(result.size, { units: 'decimal' })}</span></div>
          {#if result.handoff === 'triggered'}
            <p class="hint">
              The supervisor is draining connections and handing off to the new
              process. Refresh the running version above to confirm the PID
              changed.
            </p>
          {:else if result.handoff === 'staged_only'}
            <p class="hint">
              This instance runs in single-process mode, so no live handoff was
              performed. The binary is staged and takes effect on the next
              restart. Run Lorica with <code>--workers auto</code> (the packaged
              systemd unit does) for a true zero-downtime upgrade.
            </p>
          {:else}
            <p class="hint">
              The binary is staged, but the handoff signal could not be
              delivered (an upgrade may already be in progress). Retry once it
              settles; the staged binary is in place.
            </p>
          {/if}
        </div>
      {/if}

      <div class="settings-dialog-actions">
        <button class="btn btn-warning" onclick={requestUpgrade} disabled={!canSubmit}>
          {uploading ? 'Uploading...' : 'Verify & stage upgrade'}
        </button>
      </div>
      {/if}
    </div>
  {/if}
</section>

{#if confirming}
  <!-- Enter deliberately does not confirm: the upgrade replaces this
       process and cannot be undone from the dashboard. -->
  <Modal title="Start binary upgrade?" class="upgrade-confirm" testid="upgrade-confirm" onrequestclose={cancelUpgrade}>
    <p class="confirm-text">
      The server will verify the signature, stage the new binary, then
      replace this process. This cannot be undone from the dashboard.
    </p>

    {#if previewLoading}
      <p class="hint" role="status">Reading this node's open connections...</p>
    {:else if previewError}
      <p class="hint" data-testid="upgrade-preview-error">
        The upgrade preview could not be read ({previewError}). The upgrade
        can still start.
      </p>
    {:else if preview}
      {#if preview.previous_generation}
        <p class="upgrade-warning" role="note" data-testid="upgrade-previous-generation">
          An earlier generation (PID {preview.previous_generation.pid}) is
          still draining from the previous upgrade. Upgrading again is
          allowed: it keeps its connections until its own deadline, beside
          this process and the new one.
        </p>
      {/if}
      {#if preview.handoff_available}
        <p class="confirm-text" data-testid="upgrade-drain">
          {#if nodeTransferOff}
            Live transfer is off on this node (Settings), so every open
            connection drains for up to
            <strong>{preview.drain_timeout_s} seconds</strong> (the drain
            timeout in Settings) while the new process takes over, then the
            old process closes what is still open.
          {:else}
            Stream connections and sessions eligible for transfer are handed
            to the new process and carry on. Every other open connection, HTTP
            included, drains for up to
            <strong>{preview.drain_timeout_s} seconds</strong> (the drain
            timeout in Settings) while the new process takes over, then the
            old process closes what is still open.
          {/if}
        </p>
        <p class="confirm-text" data-testid="upgrade-mixed-versions">
          An upgrade from or to a 1.11.x binary, or to one run with another
          worker count, transfers nothing: every connection drains.
        </p>
      {:else}
        <p class="confirm-text" data-testid="upgrade-staged-only">
          This node runs in single-process mode: the binary is staged and
          takes effect on the next restart, with no live handoff.
        </p>
      {/if}
      {#if openStreams.length > 0}
        <div class="table-wrapper">
          <table data-testid="upgrade-streams">
            <thead>
              <tr>
                <th>Stream</th>
                <th>Open</th>
                <th title="Connections or sessions a transfer would hand over now">Transfer</th>
                <th title="Connections or sessions the old process would drain">Drain</th>
                <th>On upgrade</th>
                <th>Decided by</th>
              </tr>
            </thead>
            <tbody>
              {#each openStreams as stream (stream.stream_id)}
                <tr>
                  <td>{stream.name} <span class="protocol">{stream.protocol.toUpperCase()}</span></td>
                  <td>{stream.established}</td>
                  <td>{stream.transfer_eligible}</td>
                  <td>{stream.draining}</td>
                  <td>{onUpgradeLabel(stream.on_upgrade, preview.drain_timeout_s)}</td>
                  <td>{decidedByLabel(stream.transfer)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if preview.streams.length > 0}
        <p class="hint">No stream holds an open connection on this node.</p>
      {/if}
    {/if}

    <div class="form-actions">
      <button class="btn btn-cancel" onclick={cancelUpgrade} data-autofocus>Cancel</button>
      <button class="btn btn-warning" onclick={confirmUpgrade} disabled={previewLoading}>
        Start upgrade
      </button>
    </div>
  </Modal>
{/if}

<style>
  .running-info {
    display: flex;
    gap: var(--space-6);
    flex-wrap: wrap;
  }
  .running-info > div {
    display: flex;
    flex-direction: column;
    gap: 0.125rem;
  }
  .info-label {
    font-size: 0.75rem;
    color: var(--color-text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .info-value {
    font-size: 1rem;
    font-weight: 600;
  }
  .mono {
    font-family: var(--mono);
    font-weight: 400;
    word-break: break-all;
  }
  .mode-toggle {
    display: flex;
    gap: var(--space-4);
  }
  .mode-toggle label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }
  .stage-success {
    border: 1px solid var(--color-green);
    border-radius: 0.5rem;
    padding: 0.75rem 1rem;
    margin-top: var(--space-3);
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
  }
  .key-hint {
    margin: 0.5rem 0 0;
    font-size: 0.8125rem;
  }
  .confirm-text {
    color: var(--color-text-muted);
    font-size: 0.875rem;
    line-height: 1.5;
    margin: 0 0 0.75rem;
  }
  /* The warning toast's pair (Toast.svelte, held at WCAG AA by
     app-contrast.test.ts): the -text colour on the -subtle tint over the
     elevated surface, which is the modal's own background. */
  .upgrade-warning {
    background-color: var(--color-bg-elevated);
    background-image: linear-gradient(var(--color-orange-subtle), var(--color-orange-subtle));
    color: var(--color-orange-text);
    border: 1px solid var(--color-orange);
    border-radius: var(--radius-md);
    padding: 0.5rem 0.75rem;
    font-size: 0.8125rem;
    line-height: 1.45;
    margin: 0 0 0.75rem;
  }
  :global(.upgrade-confirm) td {
    font-size: var(--text-sm);
  }
  .pair-aborts {
    margin: 0 0 0.75rem;
    padding-left: 1.25rem;
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }
  .protocol {
    font-size: var(--text-xs);
    color: var(--color-text-muted);
    margin-left: 0.25rem;
  }
</style>
