<script lang="ts">
  import { untrack } from 'svelte';
  import {
    api,
    type BackendResponse,
    type CertificateResponse,
    type StreamReadResponse,
    type StreamStatus,
  } from '../lib/api';
  import { canWrite } from '../lib/auth';
  import { readOnlyHint, revealField, type DrawerTab } from '../lib/drawer';
  import {
    STREAM_TABS,
    buildBody,
    buildCreateBody,
    draftChips,
    draftOf,
    draftPreview,
    editDraftError,
    fieldTab,
    fieldsFor,
    newDraft,
    refusedFieldId,
    riskyDraftChanges,
    shapeOf,
    tabsFor,
    type StreamDraft,
    type StreamTab,
  } from '../lib/stream-form';
  import { streamBadges } from '../lib/streams';
  import { showToast } from '../lib/toast';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import Drawer from './Drawer.svelte';
  import GeneralTab from './stream-tabs/GeneralTab.svelte';
  import BackendsTab from './stream-tabs/BackendsTab.svelte';
  import TlsTab from './stream-tabs/TlsTab.svelte';
  import ConnectionTab from './stream-tabs/ConnectionTab.svelte';
  import UdpTab from './stream-tabs/UdpTab.svelte';
  import ProtectionTab from './stream-tabs/ProtectionTab.svelte';

  interface Props {
    open: boolean;
    /** The stream edited, `null` for a new one. */
    editing: StreamReadResponse | null;
    /** The edited stream's status, for its badges. */
    status: StreamStatus | null;
    backends: BackendResponse[];
    certificates: CertificateResponse[];
    /** Open the stream to read it: every control disabled, no Save. A session that cannot write always reads. */
    readOnly?: boolean;
    onsave: () => void | Promise<void>;
    onclose: () => void;
  }

  let { open, editing, status, backends, certificates, readOnly = false, onsave, onclose }: Props = $props();

  let draft: StreamDraft = $state(newDraft());
  let activeTab: StreamTab = $state('general');
  /** The server's refusal, and the tab holding the field it names. */
  let refusal: { tab: StreamTab; message: string } | null = $state(null);
  let submitting = $state(false);
  let drawerEl: HTMLElement | undefined = $state();
  /** The draft as the drawer opened, to tell an edit from none. */
  let initialDraftJson = $state('');
  let showUnsavedConfirm = $state(false);

  // A fresh draft each time the drawer opens or turns to another stream.
  $effect(() => {
    if (!open) return;
    const fresh = editing ? draftOf(editing) : newDraft();
    untrack(() => {
      draft = fresh;
      initialDraftJson = JSON.stringify(fresh);
      activeTab = 'general';
      refusal = null;
      showUnsavedConfirm = false;
    });
  });

  const hasUnsavedChanges = $derived(open && initialDraftJson !== '' && JSON.stringify(draft) !== initialDraftJson);

  // Escape, the backdrop and Cancel all come here: an edit is not lost
  // to a stray key or click.
  function handleClose() {
    if (hasUnsavedChanges) {
      showUnsavedConfirm = true;
      return;
    }
    onclose();
  }

  const creating = $derived(editing === null);
  const shape = $derived(shapeOf(draft));
  const fields = $derived(fieldsFor(shape.protocol, shape.tlsMode));
  const shownTabs = $derived(STREAM_TABS.filter((t) => tabsFor(shape.protocol, shape.tlsMode).includes(t.id)));
  const badges = $derived(editing ? streamBadges(editing, status) : []);
  const locked = $derived(readOnly || !$canWrite);
  const lockedHint = $derived(locked ? readOnlyHint('streams') : '');
  const risks = $derived(editing && !locked ? riskyDraftChanges(editing, draft) : []);

  // A switch of protocol or TLS mode can hide the tab on show: General,
  // which every shape has, stands in.
  const shownTab: StreamTab = $derived(shownTabs.some((t) => t.id === activeTab) ? activeTab : 'general');

  const drawerTabs: DrawerTab[] = $derived(shownTabs.map((t) => ({ ...t, error: refusal?.tab === t.id })));

  function refuse(tab: StreamTab, message: string, fieldId: string | null) {
    refusal = { tab, message };
    activeTab = tab;
    if (drawerEl) revealField(drawerEl, fieldId);
  }

  async function save() {
    const refused = editing ? editDraftError(draft) : null;
    if (refused) {
      refuse(refused.tab, refused.message, null);
      return;
    }
    submitting = true;
    refusal = null;
    const res = editing
      ? await api.updateStream(editing.id, buildBody(draft, 'edit'))
      : await api.createStream(buildCreateBody(draft));
    submitting = false;
    if (res.error) {
      // A refusal can name a field on a tab this shape does not show (a
      // field the stored stream still holds); it is then shown on
      // General, which every shape has, rather than nowhere.
      const named = fieldTab(res.error.message);
      const tab = shownTabs.some((t) => t.id === named) ? named : 'general';
      refuse(tab, res.error.message, refusedFieldId(res.error.message));
      return;
    }
    for (const warning of res.data?.warnings ?? []) showToast(`Saved, with a warning: ${warning}`, 'warning', 10_000);
    showToast(editing ? `Stream ${editing.name} updated` : 'Stream created', 'success');
    await onsave();
    onclose();
  }
</script>

{#if open}
  <Drawer
    title={locked ? 'Stream' : creating ? 'New Stream' : 'Edit Stream'}
    preview={draftPreview(draft, editing)}
    chips={draftChips(draft)}
    badges={badges.length > 0 ? streamBadgeList : undefined}
    {lockedHint}
    error={refusal?.message ?? ''}
    tabs={drawerTabs}
    {risks}
    bind:activeTab={() => shownTab, (id) => { activeTab = id as StreamTab; }}
    bind:panel={drawerEl}
    onclose={handleClose}
  >
    {#if shownTab === 'general'}
      <GeneralTab bind:draft {fields} protocol={shape.protocol} {creating} />
    {:else if shownTab === 'backends'}
      <BackendsTab bind:draft {backends} perRule={fields.has('match_rules')} protocol={shape.protocol} />
    {:else if shownTab === 'tls'}
      <TlsTab bind:draft {fields} protocol={shape.protocol} {creating} {certificates} />
    {:else if shownTab === 'connection'}
      <ConnectionTab bind:draft {fields} protocol={shape.protocol} {creating} />
    {:else if shownTab === 'udp'}
      <UdpTab bind:draft {creating} />
    {:else if shownTab === 'protection'}
      <ProtectionTab bind:draft {fields} protocol={shape.protocol} {creating} />
    {/if}

    {#snippet footerNotes()}
      {#if !locked}
        <p class="hint footer-hint">
          {#if creating}
            Empty fields take the server's default.
          {:else}
            An emptied number keeps its current value; an emptied optional limit goes back to its default.
          {/if}
          Every cap and rate applies on each node that binds the stream.
        </p>
      {/if}
    {/snippet}

    {#snippet actions()}
      <button class="btn btn-cancel" onclick={handleClose}>{locked ? 'Close' : 'Cancel'}</button>
      {#if !locked}
        <button class="btn btn-primary" disabled={submitting} onclick={() => void save()}>
          {submitting ? 'Saving...' : creating ? 'Create' : 'Update'}
        </button>
      {/if}
    {/snippet}
  </Drawer>
{/if}

{#if showUnsavedConfirm}
  <ConfirmDialog
    title="Discard Unsaved Changes"
    message="You have unsaved edits in this drawer. Closing now will lose them."
    confirmLabel="Discard"
    confirmStyle="danger"
    onconfirm={() => { showUnsavedConfirm = false; onclose(); }}
    oncancel={() => { showUnsavedConfirm = false; }}
  />
{/if}

{#snippet streamBadgeList()}
  <span class="drawer-badges" role="group" aria-label="Stream badges">
    {#each badges as b (b.kind)}
      <span class="badge {b.className}" title={b.help}>{b.label}</span>
    {/each}
  </span>
{/snippet}

<style>
  .drawer-badges { display: flex; flex-wrap: wrap; gap: 0.3125rem; }
  .drawer-badges .badge { cursor: help; font-size: var(--text-xs); }
  .footer-hint { margin: 0; }
</style>
