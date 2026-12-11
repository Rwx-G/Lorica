<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { DrawerChip, DrawerTab } from '../lib/drawer';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import Icon from './Icon.svelte';

  /**
   * The editor drawer docked to the right edge, shared by the route and
   * stream editors: header (title, live preview, chips), tab bar, body,
   * error zone and footer. The owner keeps the form and says whether it
   * holds unsaved edits (`dirty`); the drawer guards every way out but a
   * save: Escape, the backdrop, the close button and the `close` it
   * hands to `actions` ask before discarding, then call `onclose`.
   */
  interface Props {
    title: string;
    /** One line next to the title, built from the form as it stands. */
    preview?: string;
    chips?: DrawerChip[];
    /** Extra header marks after the chips (a stream's risk badges). */
    badges?: Snippet;
    /** Why the controls are disabled, shown as a banner; empty when they are not. */
    lockedHint?: string;
    /** The save's refusal, above the tabs. */
    error?: string;
    tabs: DrawerTab[];
    activeTab: string;
    /** Changes that have a large blast radius if saved by mistake. */
    risks?: string[];
    /** The drawer's panel, for the owner to find a field in. */
    panel?: HTMLElement;
    /** The form differs from what the drawer opened with: closing asks first. */
    dirty?: boolean;
    /** Closes the drawer, once a dirty form's edits were confirmed discarded. */
    onclose: () => void;
    children: Snippet;
    /** Notes above the footer buttons. */
    footerNotes?: Snippet;
    /** The footer buttons; `close` is the guarded close, for a Cancel button. */
    actions: Snippet<[close: () => void]>;
  }

  let {
    title,
    preview = '',
    chips = [],
    badges,
    lockedHint = '',
    error = '',
    tabs,
    activeTab = $bindable(),
    risks = [],
    panel = $bindable(),
    dirty = false,
    onclose,
    children,
    footerNotes,
    actions,
  }: Props = $props();

  const titleId = $props.id();
  const tabId = (id: string) => `${titleId}-tab-${id}`;

  let confirmingDiscard = $state(false);

  /** Every close but a save's: an edit is not lost to a stray key or click. */
  function requestClose() {
    if (dirty) {
      confirmingDiscard = true;
      return;
    }
    onclose();
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') requestClose();
  }

  // The tab bar is one tab stop; the arrows move along it (WAI-ARIA tabs).
  function handleTabKeydown(e: KeyboardEvent, index: number) {
    const last = tabs.length - 1;
    const next =
      e.key === 'ArrowRight' ? (index === last ? 0 : index + 1)
      : e.key === 'ArrowLeft' ? (index === 0 ? last : index - 1)
      : e.key === 'Home' ? 0
      : e.key === 'End' ? last
      : null;
    if (next === null) return;
    e.preventDefault();
    activeTab = tabs[next].id;
    document.getElementById(tabId(tabs[next].id))?.focus();
  }
</script>

<div class="drawer-overlay" onkeydown={handleKeydown} role="dialog" aria-labelledby={titleId} aria-modal="true" tabindex="-1">
  <!-- Backdrop: separate DOM branch so clicks don't interfere with drawer buttons (Svelte 5 event delegation) -->
  <div class="drawer-backdrop" role="presentation" onclick={requestClose}></div>
  <div class="drawer" role="document" bind:this={panel}>
    <div class="drawer-header">
      <div class="drawer-header-left">
        <div class="drawer-title-row">
          <h2 id={titleId}>{title}</h2>
          {#if preview}
            <span class="drawer-preview" title={preview}>{preview}</span>
          {/if}
        </div>
        {#if chips.length > 0 || badges}
          <div class="summary-chips">
            {#if chips.length > 0}
              <span class="chip-group" role="group" aria-label="Effective configuration summary">
                {#each chips as chip, i (i)}
                  <span class="chip" data-tone={chip.tone}>{chip.label}</span>
                {/each}
              </span>
            {/if}
            {@render badges?.()}
          </div>
        {/if}
      </div>
      <button class="btn-icon" onclick={requestClose} title="Close" aria-label="Close drawer">
        <Icon name="x" size={20} />
      </button>
    </div>

    {#if lockedHint || error}
      <div class="drawer-notices">
        {#if lockedHint}
          <div class="drawer-locked" role="note">{lockedHint}</div>
        {/if}
        {#if error}
          <div class="form-error drawer-error" role="alert">{error}</div>
        {/if}
      </div>
    {/if}

    <div class="tab-bar" role="tablist">
      {#each tabs as tab, i (tab.id)}
        <button
          type="button"
          id={tabId(tab.id)}
          class="tab-btn"
          class:active={activeTab === tab.id}
          class:has-error={tab.error}
          role="tab"
          aria-selected={activeTab === tab.id}
          tabindex={activeTab === tab.id ? 0 : -1}
          onclick={() => { activeTab = tab.id; }}
          onkeydown={(e) => handleTabKeydown(e, i)}
        >
          {tab.label}
          {#if tab.dot}
            <span class="tab-dot" role="img" aria-label={tab.dot} title={tab.dot}></span>
          {/if}
        </button>
      {/each}
    </div>

    <div class="drawer-body" role="tabpanel" aria-labelledby={tabId(activeTab)}>
      <!-- A fieldset, so a locked drawer disables every control in one attribute. -->
      <fieldset disabled={lockedHint !== ''}>
        {@render children()}
      </fieldset>
    </div>

    <div class="drawer-footer">
      {#if risks.length > 0}
        <div class="drawer-note" role="note">
          <strong>Risky change{risks.length > 1 ? 's' : ''} before save:</strong>
          <ul>
            {#each risks as risk, i (i)}
              <li>{risk}</li>
            {/each}
          </ul>
        </div>
      {/if}
      {@render footerNotes?.()}
      <div class="drawer-footer-actions">
        {@render actions(requestClose)}
      </div>
    </div>
  </div>
</div>

{#if confirmingDiscard}
  <ConfirmDialog
    title="Discard Unsaved Changes"
    message="You have unsaved edits in this drawer. Closing now will lose them."
    confirmLabel="Discard"
    confirmStyle="danger"
    onconfirm={() => { confirmingDiscard = false; onclose(); }}
    oncancel={() => { confirmingDiscard = false; }}
  />
{/if}

<style>
  .drawer-overlay {
    position: fixed;
    inset: 0;
    z-index: 100;
    display: flex;
    justify-content: flex-end;
  }

  .drawer-backdrop {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
  }

  .drawer {
    position: relative;
    z-index: 1;
    /* clamp(min, preferred, max): 900px minimum on narrow screens,
       55 % of viewport for comfortable editing on full-HD and above,
       1280px hard cap so 4K screens do not drown the form in
       whitespace. */
    width: clamp(900px, 55vw, 1280px);
    max-width: 100vw;
    height: 100vh;
    background: var(--color-bg-card);
    border-left: 1px solid var(--color-border);
    display: flex;
    flex-direction: column;
    animation: slide-in 0.25s ease-out;
  }

  @keyframes slide-in {
    from { transform: translateX(100%); }
    to { transform: translateX(0); }
  }

  @media (prefers-reduced-motion: reduce) {
    .drawer { animation: none; }
  }

  .drawer-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    padding: 1rem 1.5rem;
    border-bottom: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .drawer-header-left {
    display: flex;
    flex-direction: column;
    gap: 0.375rem;
    min-width: 0;
    flex: 1;
  }

  .drawer-title-row {
    display: flex;
    align-items: baseline;
    gap: 1rem;
    min-width: 0;
  }

  .drawer-title-row h2 {
    margin: 0;
    white-space: nowrap;
  }

  .drawer-preview {
    font-size: 0.8125rem;
    color: var(--color-text-muted);
    font-family: var(--mono);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Summary chips: a compact, colour-coded read-out of the edited
     item's effective configuration. Stays visible whatever the active
     tab, so an operator can tell at a glance what is armed without
     clicking through each tab. */
  .summary-chips,
  .chip-group {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3125rem;
    max-width: 100%;
  }

  .chip {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    border-radius: 9999px;
    font-size: 0.6875rem;
    font-weight: 600;
    line-height: 1.4;
    white-space: nowrap;
    border: 1px solid transparent;
  }

  .chip[data-tone='blue']   { color: #3b82f6; background: rgba(59,  130, 246, 0.12); border-color: rgba(59,  130, 246, 0.25); }
  .chip[data-tone='green']  { color: #10b981; background: rgba(16,  185, 129, 0.12); border-color: rgba(16,  185, 129, 0.25); }
  .chip[data-tone='purple'] { color: #8b5cf6; background: rgba(139, 92,  246, 0.12); border-color: rgba(139, 92,  246, 0.25); }
  .chip[data-tone='cyan']   { color: #06b6d4; background: rgba(6,   182, 212, 0.12); border-color: rgba(6,   182, 212, 0.25); }
  .chip[data-tone='red']    { color: #ef4444; background: rgba(239, 68,  68,  0.12); border-color: rgba(239, 68,  68,  0.25); }
  .chip[data-tone='orange'] { color: #f59e0b; background: rgba(245, 158, 11,  0.12); border-color: rgba(245, 158, 11,  0.25); }
  .chip[data-tone='slate']  { color: #64748b; background: rgba(100, 116, 139, 0.12); border-color: rgba(100, 116, 139, 0.25); }
  .chip[data-tone='teal']   { color: #14b8a6; background: rgba(20,  184, 166, 0.12); border-color: rgba(20,  184, 166, 0.25); }
  .chip[data-tone='pink']   { color: #ec4899; background: rgba(236, 72,  153, 0.12); border-color: rgba(236, 72,  153, 0.25); }

  .drawer-notices {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    padding: 0.75rem 1.5rem 0;
    flex-shrink: 0;
  }

  .drawer-locked {
    background: var(--color-primary-subtle);
    border: 1px solid var(--color-primary);
    border-radius: 0.375rem;
    color: var(--color-primary);
    padding: 0.5rem 0.75rem;
    font-size: 0.8125rem;
    line-height: 1.4;
  }

  .drawer-error {
    margin: 0;
    overflow-wrap: anywhere;
  }

  /* Horizontally scrollable tab bar with a right-edge fade to hint at
     off-screen tabs. */
  .tab-bar {
    display: flex;
    gap: 0;
    padding: 0 1.5rem;
    border-bottom: 1px solid var(--color-border);
    overflow-x: auto;
    flex-shrink: 0;
    scrollbar-width: thin;
    mask-image: linear-gradient(to right, black 0, black calc(100% - 2rem), transparent 100%);
    -webkit-mask-image: linear-gradient(to right, black 0, black calc(100% - 2rem), transparent 100%);
  }

  .tab-btn {
    position: relative;
    padding: 0.75rem 1rem;
    border: none;
    background: none;
    color: var(--color-text-muted);
    font-size: 0.8125rem;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    border-bottom: 2px solid transparent;
    transition: color 0.15s, border-color 0.15s;
  }

  .tab-btn:hover {
    color: var(--color-text);
  }

  .tab-btn.active {
    color: var(--color-primary);
    border-bottom-color: var(--color-primary);
  }

  .tab-btn.has-error {
    color: var(--color-red-text);
  }

  .tab-btn.has-error.active {
    border-bottom-color: var(--color-red);
  }

  /* The primary-colour fill signals the dot to sighted users; the 1px
     outer ring keeps it visible when colour perception alone is not
     enough (contrast and forced-colors modes, WCAG 1.4.1). Screen
     readers read the dot's own label. */
  .tab-dot {
    position: absolute;
    top: 0.5rem;
    right: 0.25rem;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--color-primary);
    box-shadow: 0 0 0 1px var(--color-bg-card);
    outline: 1px solid var(--color-primary);
    outline-offset: 0;
  }

  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 1.5rem;
    min-width: 0;
  }

  fieldset {
    border: none;
    margin: 0;
    padding: 0;
    min-width: 0;
  }

  .drawer-footer {
    display: flex;
    flex-direction: column;
    gap: 0.75rem;
    padding: 1rem 1.5rem;
    border-top: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .drawer-footer-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.75rem;
  }

  /* A warn note above the Save button, so an operator reads what a save
     is about to do before clicking. The owner's own notes take the same
     look through this class. */
  .drawer-footer :global(.drawer-note) {
    padding: 0.625rem 0.875rem;
    background: rgba(245, 158, 11, 0.08);
    border-left: 3px solid var(--color-orange, #f59e0b);
    border-radius: 0 0.25rem 0.25rem 0;
    font-size: 0.8125rem;
    color: var(--color-text);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .drawer-footer :global(.drawer-note > strong) { display: block; color: var(--color-text-heading); margin-bottom: 0.25rem; }
  .drawer-footer :global(.drawer-note ul) { margin: 0; padding-left: 1.125rem; }
  .drawer-footer :global(.drawer-note li) { margin-bottom: 0.25rem; }
  .drawer-footer :global(.drawer-note li:last-child) { margin-bottom: 0; }

  @media (max-width: 960px) {
    .drawer {
      width: 100vw;
    }
  }
</style>
