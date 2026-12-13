<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { draftDrainsOnUpgrade, scalarRows, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import ScalarSection from './ScalarSection.svelte';

  interface Props {
    draft: StreamDraft;
    fields: ReadonlySet<StreamField>;
    protocol: StreamProtocol;
    creating: boolean;
  }

  let { draft = $bindable(), fields, protocol, creating }: Props = $props();

  const drainsOnUpgrade = $derived(draftDrainsOnUpgrade(draft));
</script>

<div class="tab-content">
  {#if protocol === 'udp'}
    <p class="hint">A UDP stream takes the connection settings that have a meaning per session; its own are on the UDP tab.</p>
  {/if}
  <ScalarSection
    title="Balancing"
    description="How a backend is picked, how often a connect is tried, and what a backend going down does."
    accent="blue"
    bind:draft
    rows={scalarRows('connection', 'balancing', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Timeouts"
    description="How long a connect may take, and how long a connection may sit idle or last."
    accent="cyan"
    bind:draft
    rows={scalarRows('connection', 'timeouts', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Keepalive"
    description="TCP keepalive probes on the connections to the backends."
    accent="teal"
    bind:draft
    rows={scalarRows('connection', 'keepalive', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Limits"
    description="How many connections the stream holds, and how fast each one may move bytes."
    accent="orange"
    bind:draft
    rows={scalarRows('connection', 'limits', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="PROXY protocol"
    description="The client address passed to the backends, and the one trusted from a proxy in front."
    accent="purple"
    bind:draft
    rows={scalarRows('connection', 'proxy', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Source"
    description="The local addresses connections to the backends leave from, and the local backends allowed."
    accent="slate"
    bind:draft
    rows={scalarRows('connection', 'source', fields, creating)}
    {protocol}
    {creating}
  />
  <ScalarSection
    title="Hot upgrade"
    description="Whether an upgrade hands the stream's connections to the new process or drains them."
    accent="green"
    bind:draft
    rows={scalarRows('connection', 'upgrade', fields, creating)}
    {protocol}
    {creating}
  >
    {#if drainsOnUpgrade}
      <p class="hint" data-testid="stream-drains-on-upgrade">
        This stream terminates or originates TLS, whose session state no other process can take over, so a hot upgrade
        drains its connections whatever the transfer settings say.
      </p>
    {/if}
  </ScalarSection>
</div>
