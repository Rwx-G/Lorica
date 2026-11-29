<script lang="ts">
  import { clusterStatus, isClustered } from '../../lib/cluster';
  import { nodeLocalSettings } from '../../lib/settings-access';

  /**
   * Whether a settings field replicates to every node or stays on this
   * one, read from the server's `node_local_fields`. Shown on a node in
   * a fleet only, where the difference exists.
   */
  interface Props {
    field: string;
  }

  let { field }: Props = $props();

  const scope = $derived(
    !isClustered($clusterStatus) || $nodeLocalSettings === null
      ? null
      : $nodeLocalSettings.includes(field)
        ? 'node'
        : 'fleet',
  );
</script>

{#if scope === 'node'}
  <span class="badge badge-gray settings-scope-badge" title="Never replicated: each node holds its own value.">Node-local</span>
{:else if scope === 'fleet'}
  <span class="badge badge-blue settings-scope-badge" title="Replicated from the control plane to every node.">Fleet-wide</span>
{/if}
