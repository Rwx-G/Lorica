<script lang="ts">
  import { clusterStatus, isControlPlane } from '../lib/cluster';

  // On a control plane, the Logs and SLA pages can show a follower's
  // figures, so a page that only ever shows this node's says so: an
  // operator coming from those pages would otherwise read these as the
  // fleet's.
  const nodeName = $derived($clusterStatus?.node_name ?? null);
</script>

{#if isControlPlane($clusterStatus)}
  <p class="text-muted this-node-note">
    This node{nodeName ? ` (${nodeName})` : ''} only: these figures are not the fleet's.
  </p>
{/if}

<style>
  .this-node-note {
    margin: 0 0 var(--space-3);
    font-size: var(--text-sm);
  }
</style>
