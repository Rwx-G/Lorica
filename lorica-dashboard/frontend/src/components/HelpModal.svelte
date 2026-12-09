<script lang="ts">
  import type { Snippet } from 'svelte';
  import Modal from './Modal.svelte';

  interface Props {
    title: string;
    children: Snippet;
    onclose: () => void;
  }

  let { title, children, onclose }: Props = $props();
</script>

<Modal {title} layout="sectioned" stacked closeLabel="Close help" onrequestclose={onclose}>
  <div class="dialog-body">
    {@render children()}
  </div>
  {#snippet footer()}
    <button class="btn btn-primary" onclick={onclose}>Got it</button>
  {/snippet}
</Modal>

<style>
  .dialog-body {
    padding: 1.25rem 1.5rem;
    color: var(--color-text);
    font-size: 0.875rem;
    line-height: 1.55;
  }

  :global(.dialog-body p) {
    margin: 0 0 0.75rem;
  }

  :global(.dialog-body p:last-child) {
    margin-bottom: 0;
  }

  :global(.dialog-body code) {
    font-family: var(--font-mono, ui-monospace, monospace);
    font-size: 0.8125rem;
    background: var(--color-bg-input);
    padding: 0.05rem 0.3rem;
    border-radius: 0.25rem;
  }

  :global(.dialog-body pre) {
    background: var(--color-bg-input);
    border: 1px solid var(--color-border);
    border-radius: 0.375rem;
    padding: 0.75rem;
    overflow-x: auto;
    font-size: 0.8125rem;
    line-height: 1.4;
    margin: 0.5rem 0;
  }

  :global(.dialog-body ul),
  :global(.dialog-body ol) {
    margin: 0.5rem 0;
    padding-left: 1.25rem;
  }

  :global(.dialog-body li) {
    margin-bottom: 0.25rem;
  }

  :global(.dialog-body a) {
    color: var(--color-primary);
    text-decoration: underline;
  }
</style>
