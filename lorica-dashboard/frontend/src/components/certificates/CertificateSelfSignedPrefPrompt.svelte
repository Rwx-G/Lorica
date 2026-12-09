<script lang="ts">
  import Modal from '../Modal.svelte';
  interface Props {
    onChoice: (choice: 'never' | 'always' | 'once') => void;
    onDismiss: () => void;
  }

  let { onChoice, onDismiss }: Props = $props();
</script>

<Modal title="Self-signed Certificate Generation" onrequestclose={onDismiss}>
  <p class="pref-text">Self-signed certificates are useful for development and testing but should not be used in production. How would you like to handle this?</p>
  <div class="pref-actions">
    <button class="btn btn-cancel" onclick={() => onChoice('never')}>Never generate</button>
    <button class="btn btn-secondary" onclick={() => onChoice('once')}>Just this once</button>
    <button class="btn btn-primary" onclick={() => onChoice('always')}>Always allow</button>
  </div>
</Modal>

<style>
  .pref-text {
    color: var(--color-text-muted);
    font-size: 0.875rem;
    line-height: 1.5;
    margin: 0 0 1.25rem;
  }

  .pref-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.75rem;
  }
</style>
