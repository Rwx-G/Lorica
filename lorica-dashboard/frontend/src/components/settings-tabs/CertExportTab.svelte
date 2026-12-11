<script lang="ts">
  import {
    api,
    type CertExportAclResponse,
    type CertExportOrphan,
    type CertExportRefusedDirectory,
    type SettingsFieldBounds,
  } from '../../lib/api';
  import {
    parseOctalMode,
    settingsNumberDefault,
    validateAbsolutePath,
    validateCertExportPattern,
    validateOctalMode,
    validatePosixId,
  } from '../../lib/validators';
  import { showToast } from '../../lib/toast';
  import { formatBytes, formatDateTime } from '../../lib/format';
  import ConfirmDialog from '../ConfirmDialog.svelte';
  import { isSuperAdmin } from '../../lib/auth';
  import SettingsSaveBar from '../settings/SettingsSaveBar.svelte';
  import { settingsReadOnlyReason } from '../../lib/settings-access';
  import ScopeBadge from '../settings/ScopeBadge.svelte';
  import Icon from '../Icon.svelte';

  /**
   * Form shape for the cert-export section. The fields on the
   * backend are typed (u32, bool) but we bind them here as the
   * user-facing representation: modes are entered in octal and
   * uids/gids are free-form text so an empty input means "unset".
   */
  interface CertExportFormShape {
    cert_export_enabled: boolean;
    cert_export_dir: string;
    cert_export_owner_uid: string;
    cert_export_group_gid: string;
    cert_export_file_mode: string;
    cert_export_dir_mode: string;
  }

  interface Props {
    settingsForm: CertExportFormShape;
    /** The settings schema, whose defaults the mode hints state. */
    schema?: SettingsFieldBounds;
    expanded: boolean;
    toggleSection: () => void;
    onSave: () => void | Promise<void>;
    settingsSaving: boolean;
    settingsError: string;
    /** Whether this section holds a change the page has not saved. */
    dirty: boolean;
  }

  let {
    settingsForm = $bindable(),
    schema = {},
    expanded,
    toggleSection,
    onSave,
    settingsSaving,
    settingsError,
    dirty,
  }: Props = $props();

  // Derived rather than set on blur: a value the form holds is judged
  // whatever put it there, and a section with an error cannot save.
  const dirErr = $derived(
    validateAbsolutePath(settingsForm.cert_export_dir) ??
      (settingsForm.cert_export_enabled && settingsForm.cert_export_dir.trim() === ''
        ? 'required when the export is enabled'
        : null),
  );
  const uidErr = $derived(validatePosixId(settingsForm.cert_export_owner_uid));
  const gidErr = $derived(validatePosixId(settingsForm.cert_export_group_gid));
  const fileModeErr = $derived(validateOctalMode(settingsForm.cert_export_file_mode));
  const dirModeErr = $derived(validateOctalMode(settingsForm.cert_export_dir_mode));

  // --- ACL list state ---
  let acls: CertExportAclResponse[] = $state([]);
  let aclsLoading = $state(false);
  let aclsError = $state('');
  let deletingAcl: CertExportAclResponse | null = $state(null);

  // --- "Add ACL" inline form ---
  let newPattern = $state('');
  let newUid = $state('');
  let newGid = $state('');
  let newPatternErr = $state<string | null>(null);
  let newUidErr = $state<string | null>(null);
  let newGidErr = $state<string | null>(null);
  let addingAcl = $state(false);

  function checkNewPattern() { newPatternErr = validateCertExportPattern(newPattern); }
  function checkNewUid() { newUidErr = validatePosixId(newUid); }
  function checkNewGid() { newGidErr = validatePosixId(newGid); }

  // --- Reapply state ---
  let reapplying = $state(false);
  let reapplyMsg = $state('');
  let reapplyOk = $state(false);
  // Kept until the next re-export, unlike the message: each entry asks
  // the operator to act, and a list that vanished after ten seconds
  // would be gone before it was copied.
  let refusedDirectories: CertExportRefusedDirectory[] = $state([]);
  let permissionsSkipped = $state(0);

  // --- Orphan sweep state ---
  let orphans: CertExportOrphan[] = $state([]);
  let orphansLoading = $state(false);
  let orphansError = $state('');
  let orphansEnabled = $state(true);
  let deletingOrphan: CertExportOrphan | null = $state(null);

  async function loadAcls() {
    aclsLoading = true;
    aclsError = '';
    const res = await api.listCertExportAcls();
    if (res.error) {
      aclsError = res.error.message;
    } else if (res.data) {
      acls = res.data.acls;
    }
    aclsLoading = false;
  }

  async function addAcl(e: Event) {
    e.preventDefault();
    checkNewPattern();
    checkNewUid();
    checkNewGid();
    if (newPatternErr || newUidErr || newGidErr) return;
    addingAcl = true;
    const body = {
      hostname_pattern: newPattern.trim(),
      allowed_uid: newUid.trim() === '' ? null : Number(newUid.trim()),
      allowed_gid: newGid.trim() === '' ? null : Number(newGid.trim()),
    };
    const res = await api.createCertExportAcl(body);
    if (res.error) {
      showToast(`Failed to add ACL: ${res.error.message}`, 'error');
    } else {
      showToast('ACL added.', 'success');
      newPattern = '';
      newUid = '';
      newGid = '';
      newPatternErr = null;
      newUidErr = null;
      newGidErr = null;
      await loadAcls();
    }
    addingAcl = false;
  }

  async function confirmDelete() {
    if (!deletingAcl) return;
    const id = deletingAcl.id;
    deletingAcl = null;
    const res = await api.deleteCertExportAcl(id);
    if (res.error) {
      showToast(`Failed to delete ACL: ${res.error.message}`, 'error');
    } else {
      showToast('ACL deleted.', 'success');
      await loadAcls();
    }
  }

  async function loadOrphans() {
    orphansLoading = true;
    orphansError = '';
    const res = await api.listCertExportOrphans();
    if (res.error) {
      orphansError = res.error.message;
    } else if (res.data) {
      orphans = res.data.orphans;
      orphansEnabled = res.data.enabled;
    }
    orphansLoading = false;
  }

  async function confirmDeleteOrphan() {
    if (!deletingOrphan) return;
    const name = deletingOrphan.name;
    deletingOrphan = null;
    const res = await api.deleteCertExportOrphan(name);
    if (res.error) {
      showToast(`Failed to delete ${name}: ${res.error.message}`, 'error');
    } else {
      showToast(`Orphan ${name} removed.`, 'success');
      await loadOrphans();
    }
  }

  async function reapply() {
    reapplying = true;
    reapplyMsg = '';
    reapplyOk = false;
    refusedDirectories = [];
    permissionsSkipped = 0;
    const res = await api.reapplyCertExport();
    if (res.error) {
      reapplyMsg = res.error.message || 'Re-export failed';
      reapplyOk = false;
    } else if (res.data) {
      if (!res.data.enabled) {
        reapplyMsg = 'Export is disabled. Enable it above and save first.';
        reapplyOk = false;
      } else {
        const parts: string[] = [`${res.data.exported} exported`];
        if (res.data.permissions_skipped > 0) parts.push(`${res.data.permissions_skipped} with permissions not applied`);
        if (res.data.skipped > 0) parts.push(`${res.data.skipped} skipped (no ACL)`);
        if (res.data.failed > 0) parts.push(`${res.data.failed} failed`);
        reapplyMsg = parts.join(', ');
        reapplyOk = res.data.failed === 0 && res.data.permissions_skipped === 0;
        refusedDirectories = res.data.refused_directories;
        permissionsSkipped = res.data.permissions_skipped;
      }
    }
    reapplying = false;
    setTimeout(() => { reapplyMsg = ''; }, 10000);
  }

  function maskedMode(decimal: string): string {
    const n = parseOctalMode(decimal);
    if (n === null) return '';
    return `0o${n.toString(8).padStart(3, '0')}`;
  }

  function octalDefault(field: string): string | null {
    const mode = settingsNumberDefault(schema, field);
    return mode === null ? null : mode.toString(8).padStart(3, '0');
  }

  // The modes a new install writes, as the schema publishes them.
  const fileModeDefault = $derived(octalDefault('cert_export_file_mode'));
  const dirModeDefault = $derived(octalDefault('cert_export_dir_mode'));

  // Read while the section is open, and refresh the ACL list every 30s
  // then, so two admins editing the same settings page do not drift. A
  // collapsed section shows nothing, so it polls nothing; opening it
  // reads both lists again.
  $effect(() => {
    if (!expanded) return;
    void loadAcls();
    void loadOrphans();
    const refresh = setInterval(loadAcls, 30_000);
    return () => clearInterval(refresh);
  });

  const hasAnyFieldErr = $derived(
    !!dirErr || !!uidErr || !!gidErr || !!fileModeErr || !!dirModeErr
  );
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Certificate export (filesystem)</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <div class="settings-warning" role="note">
        <strong>Warning.</strong> When this feature is enabled, every
        certificate's <code>privkey.pem</code> is written <strong>in
        plaintext</strong> to the export directory. Private-key
        material only lives on disk where you explicitly put it.
        Restrict ownership (operator UID / group GID), keep the
        file mode at <code>0o640</code> or stricter, and make sure
        the directory itself is on an encrypted volume.
      </div>

      <p class="settings-hint">
        Writes <code>cert.pem</code> / <code>chain.pem</code> /
        <code>fullchain.pem</code> / <code>privkey.pem</code> under
        <code>&lt;dir&gt;/&lt;hostname&gt;/</code> every time a cert
        is issued or renewed. External tools (Ansible, HAProxy
        sidecar, a backup job) can then pick up the live bundle
        directly from disk. Pair with per-pattern ACLs below to
        narrow which hostnames are exported and under which
        operator UID / GID.
      </p>

      {#if $settingsReadOnlyReason}
        <p class="settings-readonly-note" role="note">{$settingsReadOnlyReason}</p>
      {/if}
      <fieldset class="settings-form-fieldset" disabled={$settingsReadOnlyReason !== null}>
        <legend class="sr-only">Certificate export</legend>
      <div class="settings-form-row">
        <div class="settings-field-head">
          <label class="settings-toggle">
            <input type="checkbox" bind:checked={settingsForm.cert_export_enabled} />
            Enable filesystem certificate export
          </label>
          <ScopeBadge field="cert_export_enabled" />
        </div>
      </div>

      <div class="settings-form-row">
        <div class="settings-field-head">
          <label for="cert-export-dir">Export directory</label>
          <ScopeBadge field="cert_export_dir" />
        </div>
        <input
          id="cert-export-dir"
          type="text"
          bind:value={settingsForm.cert_export_dir}
          placeholder="/var/lib/lorica/exported-certs"
          autocomplete="off"
        />
        {#if dirErr}<span class="field-error" role="alert">{dirErr}</span>{/if}
        <span class="hint">
          Absolute path. Created on first export with the
          configured directory mode. The systemd unit grants
          <code>ReadWritePaths=</code> to
          <code>/var/lib/lorica/exported-certs</code> out of the
          box; point elsewhere only if you also loosen the unit
          sandbox.
        </span>
      </div>

      <h3 class="settings-subheading settings-subheading-flush">Permissions</h3>

      <div class="perm-grid">
        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="cert-export-uid">Owner UID</label>
            <ScopeBadge field="cert_export_owner_uid" />
          </div>
          <input
            id="cert-export-uid"
            type="text"
            inputmode="numeric"
            bind:value={settingsForm.cert_export_owner_uid}
            placeholder="1001"
            autocomplete="off"
          />
          {#if uidErr}<span class="field-error" role="alert">{uidErr}</span>{/if}
          <span class="hint">Leave empty for the Lorica process UID; emptying a stored UID clears it.</span>
        </div>

        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="cert-export-gid">Group GID</label>
            <ScopeBadge field="cert_export_group_gid" />
          </div>
          <input
            id="cert-export-gid"
            type="text"
            inputmode="numeric"
            bind:value={settingsForm.cert_export_group_gid}
            placeholder="2001"
            autocomplete="off"
          />
          {#if gidErr}<span class="field-error" role="alert">{gidErr}</span>{/if}
          <span class="hint">Leave empty for the Lorica process GID; emptying a stored GID clears it.</span>
        </div>

        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="cert-export-file-mode">
              File mode (octal) <strong>{maskedMode(settingsForm.cert_export_file_mode)}</strong>
            </label>
            <ScopeBadge field="cert_export_file_mode" />
          </div>
          <input
            id="cert-export-file-mode"
            type="text"
            bind:value={settingsForm.cert_export_file_mode}
            placeholder={fileModeDefault}
            autocomplete="off"
          />
          {#if fileModeErr}<span class="field-error" role="alert">{fileModeErr}</span>{/if}
          <span class="hint">
            Applied to every <code>.pem</code> file.
            {#if fileModeDefault !== null}Default <code>{fileModeDefault}</code>.{/if}
            <code>640</code> is owner rw, group r, world nothing;
            <code>600</code> if no group reader is needed.
          </span>
        </div>

        <div class="settings-form-row">
          <div class="settings-field-head">
            <label for="cert-export-dir-mode">
              Directory mode (octal) <strong>{maskedMode(settingsForm.cert_export_dir_mode)}</strong>
            </label>
            <ScopeBadge field="cert_export_dir_mode" />
          </div>
          <input
            id="cert-export-dir-mode"
            type="text"
            bind:value={settingsForm.cert_export_dir_mode}
            placeholder={dirModeDefault}
            autocomplete="off"
          />
          {#if dirModeErr}<span class="field-error" role="alert">{dirModeErr}</span>{/if}
          <span class="hint">
            Applied to the root export directory and every
            per-hostname subdirectory.{#if dirModeDefault !== null} Default <code>{dirModeDefault}</code>.{/if}
            When an ACL pattern names a UID or GID other than the
            ones above, the root also gets search for others
            (<code>o+x</code>, never <code>o+r</code>) so that
            pattern's readers can reach their own directory without
            listing the root.
          </span>
        </div>
      </div>

      </fieldset>

      <SettingsSaveBar saving={settingsSaving} error={settingsError} {dirty} blocked={hasAnyFieldErr} {onSave} />

      <hr class="section-separator" />

      <h3 class="settings-subheading settings-subheading-flush">Access control (per-pattern ACL)</h3>
      <p class="settings-hint">
        ACLs narrow which hostnames are exported and under which
        operator UID / GID. On export, Lorica picks the
        most-specific matching pattern (exact hostname &gt;
        wildcard suffix length &gt; bare <code>*</code>). If no
        pattern matches, the cert is not exported. Patterns
        accept <code>*</code> (all), <code>*.suffix.tld</code>
        (wildcard suffix), or an exact hostname.
      </p>

      {#if $isSuperAdmin}
      <form class="acl-add-form" onsubmit={addAcl}>
        <div class="acl-add-grid">
          <div class="settings-form-row">
            <label for="acl-pattern">Hostname pattern</label>
            <input
              id="acl-pattern"
              type="text"
              bind:value={newPattern}
              placeholder="*.example.com"
              autocomplete="off"
              onblur={checkNewPattern} oninput={checkNewPattern}
            />
            {#if newPatternErr}<span class="field-error" role="alert">{newPatternErr}</span>{/if}
          </div>
          <div class="settings-form-row">
            <label for="acl-uid">Allowed UID</label>
            <input
              id="acl-uid"
              type="text"
              inputmode="numeric"
              bind:value={newUid}
              placeholder="(inherit)"
              autocomplete="off"
              onblur={checkNewUid} oninput={checkNewUid}
            />
            {#if newUidErr}<span class="field-error" role="alert">{newUidErr}</span>{/if}
          </div>
          <div class="settings-form-row">
            <label for="acl-gid">Allowed GID</label>
            <input
              id="acl-gid"
              type="text"
              inputmode="numeric"
              bind:value={newGid}
              placeholder="(inherit)"
              autocomplete="off"
              onblur={checkNewGid} oninput={checkNewGid}
            />
            {#if newGidErr}<span class="field-error" role="alert">{newGidErr}</span>{/if}
          </div>
        </div>
        <div class="acl-add-actions">
          <button
            type="submit"
            class="btn btn-secondary"
            disabled={addingAcl || !!newPatternErr || !!newUidErr || !!newGidErr || newPattern.trim() === ''}
          >
            {addingAcl ? 'Adding...' : 'Add ACL'}
          </button>
        </div>
      </form>
      {/if}

      {#if aclsError}
        <div class="settings-form-error">{aclsError}</div>
      {/if}

      {#if aclsLoading && acls.length === 0}
        <p class="loading">Loading ACLs...</p>
      {:else if acls.length === 0}
        <p class="acl-empty">
          No ACL rules yet. Without at least one pattern, no
          certificate is exported.
        </p>
      {:else}
        <table class="settings-table settings-table-wide">
          <thead>
            <tr>
              <th>Pattern</th>
              <th>UID</th>
              <th>GID</th>
              <th>Created</th>
              <th class="col-actions">Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each acls as acl (acl.id)}
              <tr>
                <td><code>{acl.hostname_pattern}</code></td>
                <td>{acl.allowed_uid ?? '-'}</td>
                <td>{acl.allowed_gid ?? '-'}</td>
                <td><time datetime={acl.created_at}>{formatDateTime(acl.created_at, '-')}</time></td>
                <td class="col-actions">
                  <div class="row-actions">
                    {#if $isSuperAdmin}
                      <button
                        type="button"
                        class="btn-icon btn-icon-danger"
                        title="Delete"
                        aria-label="Delete the ACL of {acl.hostname_pattern}"
                        onclick={() => (deletingAcl = acl)}
                      >
                        <Icon name="trash" />
                      </button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}

      <hr class="section-separator" />

      {#if $isSuperAdmin}
        <h3 class="settings-subheading settings-subheading-flush">Operator actions</h3>
        <div class="settings-form-row reapply-row">
          <div class="reapply-inner">
            {#if reapplyMsg}
              <span class="settings-test-msg {reapplyOk ? 'settings-test-ok' : 'settings-test-err'}" role="status">
                {reapplyMsg}
              </span>
            {/if}
            <button
              type="button"
              class="btn btn-secondary"
              onclick={reapply}
              disabled={reapplying}
            >
              {reapplying ? 'Re-exporting...' : 'Re-export matching certificates now'}
            </button>
          </div>
          <span class="hint">
            Forces a re-export of every certificate whose hostname
            matches a configured ACL pattern. Useful after changing
            ACLs or default file modes, when you do not want to wait
            for the next ACME renewal to realign on-disk files.
            Honours the currently-persisted settings - save first if
            you just changed them.
          </span>
          {#if permissionsSkipped > 0}
            <p class="settings-hint" role="note">
              {permissionsSkipped} exported
              {permissionsSkipped === 1 ? 'certificate keeps' : 'certificates keep'}
              an owner, a group or ACLs other than the settings say: a
              chown was refused (the shipped unit grants no
              <code>CAP_CHOWN</code>), or the export directory is on a
              network filesystem whose ACLs Lorica cannot remove. The
              log names each one.
            </p>
          {/if}
          {#if refusedDirectories.length > 0}
            <div class="settings-warning refused-directories" role="note">
              <p>
                <strong>Not exported:</strong> these per-host directories
                belong to an account other than Lorica or the reader their
                pattern names, so Lorica does not write a key into them.
                Remove each one, or chown it to Lorica's user or to that
                reader, then re-export. A directory a former reader still
                owns from before 1.11.2 lands here after an upgrade: see
                the upgrade note of T9 in
                <code>docs/security/cert-export-threat-model.md</code>.
              </p>
              <table class="settings-table">
                <thead>
                  <tr>
                    <th>Directory</th>
                    <th>Owner UID</th>
                  </tr>
                </thead>
                <tbody>
                  {#each refusedDirectories as refused (refused.directory)}
                    <tr>
                      <td><code>{refused.directory}</code></td>
                      <td>{refused.owner_uid}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        </div>
      {/if}

      <h3 class="settings-subheading settings-subheading-flush">Orphan directories</h3>
      <p class="settings-hint">
        Per-hostname subdirectories found under the export root that
        no longer correspond to any live certificate. These are the
        residual bytes of a cert you deleted in the dashboard: the
        exporter leaves them in place by design (consumers that
        cached the path keep working on the stale bundle until they
        flip) so you control the removal explicitly here.
      </p>

      {#if !orphansEnabled}
        <p class="acl-empty">Export is disabled: there is nothing to scan.</p>
      {:else if orphansLoading}
        <p class="settings-hint">Scanning export directory...</p>
      {:else if orphansError}
        <div class="settings-form-error">{orphansError}</div>
      {:else if orphans.length === 0}
        <p class="acl-empty">No orphan directory found.</p>
      {:else}
        <table class="settings-table settings-table-wide">
          <thead>
            <tr>
              <th>Hostname</th>
              <th>Size</th>
              <th>Last modified</th>
              <th class="col-actions">Actions</th>
            </tr>
          </thead>
          <tbody>
            {#each orphans as o (o.name)}
              <tr>
                <td><code>{o.name}</code></td>
                <td>{formatBytes(o.size_bytes)}</td>
                <td>{formatDateTime(o.modified_at, '-')}</td>
                <td class="col-actions">
                  <div class="row-actions">
                    {#if $isSuperAdmin}
                      <button
                        type="button"
                        class="btn-icon btn-icon-danger"
                        title="Delete"
                        aria-label="Delete {o.name}"
                        onclick={() => (deletingOrphan = o)}
                      >
                        <Icon name="trash" />
                      </button>
                    {/if}
                  </div>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}

      <div class="settings-form-row orphans-actions">
        <button
          type="button"
          class="btn btn-secondary"
          onclick={loadOrphans}
          disabled={orphansLoading}
        >
          {orphansLoading ? 'Scanning...' : 'Rescan now'}
        </button>
      </div>
    </div>
  {/if}
</section>

{#if deletingOrphan}
  <ConfirmDialog
    title="Delete Orphan Directory"
    message={`Permanently delete ${deletingOrphan.name}/ from the export directory? The four PEM files (including privkey.pem) will be removed. Any consumer still reading from this path will start failing.`}
    onconfirm={confirmDeleteOrphan}
    oncancel={() => (deletingOrphan = null)}
  />
{/if}

{#if deletingAcl}
  <ConfirmDialog
    title="Delete ACL"
    message={`Delete the ACL for pattern "${deletingAcl.hostname_pattern}"? Exports for matching hostnames will stop until another pattern matches.`}
    onconfirm={confirmDelete}
    oncancel={() => (deletingAcl = null)}
  />
{/if}

<style>
  .perm-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 0.75rem 1rem;
    margin-bottom: 1rem;
  }
  /* No border-top here : the `Access control` h3 + its hint
     already open the section. A separator between the hint and
     the add form would mis-read as "new section" inside what is
     one coherent ACL block (add form + list). */
  .acl-add-form {
    margin-top: 0.5rem;
  }
  .acl-add-grid {
    display: grid;
    grid-template-columns: 2fr 1fr 1fr;
    gap: 0.5rem 1rem;
  }
  @media (max-width: 640px) {
    .acl-add-grid {
      grid-template-columns: 1fr;
    }
  }
  .acl-add-actions {
    margin-top: 0.5rem;
  }
  .acl-empty {
    font-size: var(--text-md);
    color: var(--color-text-muted);
    margin: 0.75rem 0 0;
  }
  /* The sub-headings are flush (no rule of their own): the
     `<hr class="section-separator">` elements mark the category
     boundaries, after `Save changes` and at the end of the ACL block.
     Permissions is a sub-section of the main export config, so no
     separator above its heading. */
  /* Separator between two full sub-sections. Deliberately
     distinct from the ACL / orphan table bottom borders that
     share the same `--color-border` : extra vertical breathing
     room above AND below so the reader does not read the hr as
     "last row of the table". */
  .section-separator {
    border: 0;
    border-top: 1px solid var(--color-text-muted);
    margin: var(--space-6) 0 var(--space-4);
  }
  .reapply-row {
    margin-top: 0.5rem;
  }
  /* Right-align the action row so the button matches the Save
     position (both read as per-section primary actions). Status msg
     sits to the left of the button so the reading order is "result,
     action". */
  .reapply-inner {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.25rem;
  }
  .refused-directories {
    margin-top: 0.75rem;
  }
  .refused-directories p {
    margin: 0 0 0.5rem;
  }
  .orphans-actions {
    display: flex;
    justify-content: flex-end;
    margin-top: 0.75rem;
  }
</style>
