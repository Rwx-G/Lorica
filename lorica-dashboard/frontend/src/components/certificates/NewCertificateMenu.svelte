<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '../Icon.svelte';

  interface Props {
    /** Why AD CS issuance is not offered here, `null` when it is. */
    adcsBlocker: string | null;
    /** The button text: the header's, or the empty list's. */
    label?: string;
    onacme: () => void;
    onadcs: () => void;
    onselfsigned: () => void;
    onupload: () => void;
  }

  let { adcsBlocker, label = '+ New Certificate', onacme, onadcs, onselfsigned, onupload }: Props = $props();

  const menuId = $props.id();

  interface Choice {
    key: string;
    label: string;
    hint: string;
    /** Shown but not chosen, with `hint` saying why. */
    blocked: boolean;
    /** The choice the page puts forward. */
    recommended: boolean;
    run: () => void;
  }

  const choices: Choice[] = $derived([
    {
      key: 'acme',
      label: "Let's Encrypt (ACME)",
      hint: 'Free, publicly trusted and renewed automatically, through an HTTP-01 or DNS-01 challenge.',
      blocked: false,
      recommended: true,
      run: onacme,
    },
    {
      key: 'adcs',
      label: 'AD CS',
      hint: adcsBlocker ?? 'Issued and renewed by your Active Directory certificate authority.',
      blocked: adcsBlocker !== null,
      recommended: false,
      run: onadcs,
    },
    {
      key: 'self-signed',
      label: 'Self-signed',
      hint: 'For testing: no browser trusts it.',
      blocked: false,
      recommended: false,
      run: onselfsigned,
    },
    {
      key: 'upload',
      label: 'Upload PEM',
      hint: 'A certificate and private key you already have.',
      blocked: false,
      recommended: false,
      run: onupload,
    },
  ]);

  let open = $state(false);
  let wrap: HTMLElement | undefined = $state();
  let toggle: HTMLButtonElement | undefined = $state();

  function items(): HTMLElement[] {
    return wrap ? [...wrap.querySelectorAll<HTMLElement>('[role="menuitem"]')] : [];
  }

  async function openMenu(focusIndex: number) {
    open = true;
    await tick();
    const all = items();
    all.at(focusIndex)?.focus();
  }

  function close(returnFocus: boolean) {
    open = false;
    if (returnFocus) toggle?.focus();
  }

  function choose(choice: Choice) {
    if (choice.blocked) return;
    close(false);
    choice.run();
  }

  function onToggleKeydown(event: KeyboardEvent) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      void openMenu(event.key === 'ArrowDown' ? 0 : -1);
    }
  }

  // Arrows move between the choices, a blocked one included so its
  // reason is read out; Escape and Tab leave the menu.
  function onMenuKeydown(event: KeyboardEvent) {
    const all = items();
    const at = all.indexOf(document.activeElement as HTMLElement);
    const moves: Record<string, number> = {
      ArrowDown: (at + 1) % all.length,
      ArrowUp: (at - 1 + all.length) % all.length,
      Home: 0,
      End: all.length - 1,
    };
    if (event.key in moves) {
      event.preventDefault();
      all[moves[event.key]]?.focus();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      close(true);
    } else if (event.key === 'Tab') {
      close(false);
    }
  }

  function onWindowClick(event: MouseEvent) {
    if (open && wrap && !wrap.contains(event.target as Node)) close(false);
  }
</script>

<svelte:window onclick={onWindowClick} />

<div class="new-cert" bind:this={wrap}>
  <button
    bind:this={toggle}
    type="button"
    class="btn btn-primary new-cert-toggle"
    aria-haspopup="menu"
    aria-expanded={open}
    aria-controls={open ? menuId : undefined}
    onclick={() => (open ? close(false) : void openMenu(0))}
    onkeydown={onToggleKeydown}
  >
    {label}
    <Icon name="chevron-down" size={14} />
  </button>
  {#if open}
    <div class="new-cert-menu" id={menuId} role="menu" aria-label="New certificate" tabindex="-1" onkeydown={onMenuKeydown}>
      {#each choices as choice (choice.key)}
        <button
          type="button"
          role="menuitem"
          class="new-cert-choice"
          class:recommended={choice.recommended}
          aria-disabled={choice.blocked ? 'true' : undefined}
          aria-describedby="{menuId}-{choice.key}"
          title={choice.blocked ? choice.hint : undefined}
          onclick={() => choose(choice)}
        >
          <span class="new-cert-label">
            {choice.label}
            {#if choice.recommended}<span class="badge badge-green">Recommended</span>{/if}
          </span>
          <span class="new-cert-hint" id="{menuId}-{choice.key}">{choice.hint}</span>
        </button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .new-cert {
    position: relative;
    display: inline-block;
  }

  .new-cert-toggle {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }

  .new-cert-menu {
    position: absolute;
    right: 0;
    top: calc(100% + var(--space-1));
    z-index: 20;
    width: 22rem;
    padding: var(--space-1) 0;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.18);
    display: flex;
    flex-direction: column;
    text-align: left;
  }

  .new-cert-choice {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-2) var(--space-3);
    border: none;
    border-left: 3px solid transparent;
    background: none;
    color: var(--color-text);
    font: inherit;
    text-align: left;
    cursor: pointer;
  }

  .new-cert-choice:hover {
    background: var(--color-bg-hover);
  }

  .new-cert-choice:focus-visible {
    outline: none;
    box-shadow: inset 0 0 0 2px var(--color-primary);
  }

  .new-cert-choice.recommended {
    border-left-color: var(--color-green);
    background: var(--color-green-subtle);
  }

  .new-cert-choice[aria-disabled='true'] {
    cursor: not-allowed;
  }

  .new-cert-choice[aria-disabled='true'] .new-cert-label {
    color: var(--color-text-muted);
  }

  .new-cert-label {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    font-weight: 500;
    color: var(--color-text-heading);
  }

  .new-cert-hint {
    font-size: var(--text-xs);
    color: var(--color-text-muted);
    line-height: 1.4;
    white-space: normal;
  }
</style>
