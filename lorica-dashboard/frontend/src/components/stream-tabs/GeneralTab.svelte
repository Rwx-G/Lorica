<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { clusterStatus } from '../../lib/cluster';
  import { scalarRows, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import NodeSelectorField, { nodeSelectorShown } from '../NodeSelectorField.svelte';
  import ScalarSection from './ScalarSection.svelte';

  interface Props {
    draft: StreamDraft;
    fields: ReadonlySet<StreamField>;
    protocol: StreamProtocol;
    creating: boolean;
  }

  let { draft = $bindable(), fields, protocol, creating }: Props = $props();
</script>

<div class="tab-content">
  <ScalarSection
    title="Identity"
    description="What the stream is called, how the list groups it, and whether it is in service."
    accent="blue"
    bind:draft
    rows={scalarRows('general', 'identity', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Listener"
    description="The protocol, address and ports the stream accepts clients on."
    accent="green"
    bind:draft
    rows={scalarRows('general', 'listener', fields, creating)}
    {protocol}
    {creating}
  />
  {#if nodeSelectorShown(draft.nodeSelector, $clusterStatus)}
    <ScalarSection
      title="Placement"
      description="The nodes of the fleet that bind the stream."
      accent="purple"
      bind:draft
      rows={scalarRows('general', 'placement', fields, creating)}
      {protocol}
      {creating}
    >
      <NodeSelectorField
        id="stream-node_selector"
        bind:value={draft.nodeSelector}
        hint="Cluster node names, comma-separated. The stream is bound only on the nodes named here; empty = every node of the fleet."
      />
    </ScalarSection>
  {/if}
</div>
