<!-- A dialog opened from another, for the Modal tests that need both
     mounted: Escape on the inner one must not reach the outer one. -->
<script lang="ts">
  import Modal from './components/Modal.svelte';

  interface Props {
    onouterclose: () => void;
    oninnerclose: () => void;
  }

  let { onouterclose, oninnerclose }: Props = $props();
</script>

<Modal title="Outer" onrequestclose={onouterclose}>
  <p>Outer body</p>
  <Modal title="Inner" onrequestclose={oninnerclose}>
    <button>Inner action</button>
  </Modal>
</Modal>
