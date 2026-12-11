<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { scalarsOn, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import NodeSelectorField from '../NodeSelectorField.svelte';
  import ScalarFields from './ScalarFields.svelte';

  interface Props {
    draft: StreamDraft;
    fields: ReadonlySet<StreamField>;
    protocol: StreamProtocol;
    creating: boolean;
  }

  let { draft = $bindable(), fields, protocol, creating }: Props = $props();

  const KEYS = scalarsOn('general');
</script>

<div class="tab-content">
  <ScalarFields bind:draft keys={KEYS} {fields} {protocol} {creating} />
  <NodeSelectorField
    id="stream-node_selector"
    bind:value={draft.nodeSelector}
    hint="Cluster node names, comma-separated. The stream is bound only on the nodes named here; empty = every node of the fleet."
  />
  {#if !creating}
    <p class="hint">
      Switching the protocol or the TLS mode resets, on save, every setting
      the old shape held that the new one does not take: the UDP settings,
      the TLS rules and termination, and the TCP settings UDP keeps at their
      default.
    </p>
  {/if}
</div>
