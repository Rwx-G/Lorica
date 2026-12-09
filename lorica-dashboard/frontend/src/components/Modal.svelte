<script lang="ts" module>
  /** What asked the dialog to close. */
  export type ModalCloseReason = 'escape' | 'backdrop' | 'close-button';
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { modalFocus } from '../lib/modal-focus';
  import Icon from './Icon.svelte';

  interface Props {
    /** The heading, which is also the name a screen reader announces. */
    title: string;
    /**
     * Escape, a click on the backdrop or the close button asks to close.
     * The caller shows the dialog, so it closes only when the caller
     * unmounts it: a caller that must not close yet (a pending challenge,
     * unsaved input, a request in flight) answers by doing nothing, or by
     * asking first.
     */
    onrequestclose: (reason: ModalCloseReason) => void;
    /** Whether Escape asks to close. */
    closeOnEscape?: boolean;
    /** Whether a click on the backdrop asks to close. */
    closeOnBackdrop?: boolean;
    /** Accessible name of a close button in the header; no button without it. */
    closeLabel?: string;
    /** Maximum width: a confirmation, a form, a wide table, a full workspace. */
    size?: 'sm' | 'md' | 'lg' | 'xl' | 'full';
    /**
     * `plain` pads the panel and scrolls it whole. `sectioned` separates a
     * fixed header and footer from a body that scrolls on its own, and
     * leaves the body's padding to the content.
     */
    layout?: 'plain' | 'sectioned';
    /** Opens over another dialog, so it paints above it. */
    stacked?: boolean;
    /** A class on the panel, for a caller's `:global()` rule. */
    class?: string;
    /** A `data-testid` on the panel. */
    testid?: string;
    /** Keys other than Escape, which the dialog keeps for itself. */
    onkeydown?: (e: KeyboardEvent) => void;
    children: Snippet;
    footer?: Snippet;
  }

  let {
    title,
    onrequestclose,
    closeOnEscape = true,
    closeOnBackdrop = true,
    closeLabel,
    size = 'md',
    layout = 'plain',
    stacked = false,
    class: className = '',
    testid,
    onkeydown,
    children,
    footer,
  }: Props = $props();

  const titleId = $props.id();

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      // The innermost dialog owns Escape: one press must not also close
      // the dialog or drawer it was opened from.
      e.stopPropagation();
      if (closeOnEscape) onrequestclose('escape');
      return;
    }
    onkeydown?.(e);
  }
</script>

<div
  class="modal-overlay"
  class:stacked
  role="dialog"
  aria-modal="true"
  aria-labelledby={titleId}
  tabindex="-1"
  onclick={(e) => { if (e.target === e.currentTarget && closeOnBackdrop) onrequestclose('backdrop'); }}
  onkeydown={handleKeydown}
  {@attach modalFocus}
>
  <div class="modal-panel size-{size} layout-{layout} {className}" role="document" data-testid={testid}>
    <div class="modal-header">
      <h2 id={titleId}>{title}</h2>
      {#if closeLabel}
        <button type="button" class="btn-icon" onclick={() => onrequestclose('close-button')} aria-label={closeLabel}>
          <Icon name="x" size={18} />
        </button>
      {/if}
    </div>
    <div class="modal-body">
      {@render children()}
    </div>
    {#if footer}
      <div class="modal-footer">
        {@render footer()}
      </div>
    {/if}
  </div>
</div>

<style>
  .modal-overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.6);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
    z-index: 100;
    animation: fadeIn var(--transition-fast);
  }

  .modal-overlay.stacked {
    z-index: 150;
  }

  .modal-panel {
    display: flex;
    flex-direction: column;
    width: 100%;
    max-height: 90vh;
    background: var(--color-bg-elevated);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-lg);
    animation: slideUp var(--transition-base);
  }

  .size-sm { max-width: 400px; }
  .size-md { max-width: 520px; }
  .size-lg { max-width: 700px; }
  .size-xl { max-width: 820px; }
  .size-full { max-width: 1200px; }

  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
  }

  .modal-header h2 {
    margin: 0;
    font-size: 1.25rem;
  }

  .size-sm .modal-header h2,
  .layout-sectioned .modal-header h2 {
    font-size: 1rem;
  }

  .layout-plain {
    padding: var(--space-6);
    overflow-y: auto;
  }

  .layout-plain .modal-header {
    margin-bottom: var(--space-5);
  }

  .size-sm.layout-plain .modal-header {
    margin-bottom: var(--space-3);
  }

  .layout-plain .modal-footer {
    margin-top: var(--space-6);
  }

  .layout-sectioned {
    overflow: hidden;
  }

  .layout-sectioned .modal-header {
    padding: var(--space-4) var(--space-6);
    border-bottom: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .layout-sectioned .modal-body {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  .layout-sectioned .modal-footer {
    padding: var(--space-3) var(--space-6);
    border-top: 1px solid var(--color-border);
    flex-shrink: 0;
  }

  .modal-footer {
    display: flex;
    justify-content: flex-end;
    gap: var(--space-3);
  }
</style>
