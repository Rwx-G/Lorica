<script lang="ts">
  import Modal from './Modal.svelte';

  interface Props {
    title: string;
    message: string;
    confirmLabel?: string;
    confirmStyle?: 'danger' | 'primary' | 'warning';
    onconfirm: () => void;
    oncancel: () => void;
  }

  let { title, message, confirmLabel = 'Delete', confirmStyle = 'danger', onconfirm, oncancel }: Props = $props();

  function confirmClass(s: 'danger' | 'primary' | 'warning'): string {
    if (s === 'primary') return 'btn-primary';
    if (s === 'warning') return 'btn-warning';
    return 'btn-danger-solid';
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Enter' && !(e.target instanceof HTMLButtonElement)) {
      // A focused button answers Enter itself: focus starts on Cancel,
      // and Enter there must cancel, not confirm.
      e.preventDefault();
      onconfirm();
    }
  }
</script>

<Modal {title} size="sm" onrequestclose={oncancel} onkeydown={handleKeydown}>
  <p>{message}</p>
  {#snippet footer()}
    <button class="btn btn-cancel" onclick={oncancel} data-autofocus>Cancel</button>
    <button class="btn {confirmClass(confirmStyle)}" onclick={onconfirm}>{confirmLabel}</button>
  {/snippet}
</Modal>

<style>
  p {
    color: var(--color-text-muted);
    margin: 0;
    font-size: 0.875rem;
    line-height: 1.5;
  }
</style>
