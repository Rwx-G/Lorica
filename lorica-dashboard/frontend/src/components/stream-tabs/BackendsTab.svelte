<script lang="ts">
  import type { BackendResponse, StreamProtocol } from '../../lib/api';
  import type { StreamDraft } from '../../lib/stream-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import LinkSet from './LinkSet.svelte';

  interface Props {
    draft: StreamDraft;
    backends: BackendResponse[];
    /** A stream routing by rules links its backends per rule, not at the stream level. */
    perRule: boolean;
    protocol: StreamProtocol;
  }

  let { draft = $bindable(), backends, perRule, protocol }: Props = $props();

  const LINKS_DESCRIPTION = 'The backends the stream forwards to, and the most connections each may hold on a node.';
</script>

<div class="tab-content">
  {#if perRule}
    {#if draft.rules.length === 0}
      <p class="hint">A stream routing by rules lists its backends per rule: add a rule on the TLS tab first.</p>
    {/if}
    {#each draft.rules as rule, i (i)}
      <section class="subsection" aria-label="Backends of rule {rule.name || i + 1}">
        <SubsectionHeader title="Rule {rule.name || `#${i + 1}`}" description={LINKS_DESCRIPTION} accent="purple" />
        <div class="subsection-body">
          <LinkSet
            idPrefix="stream-rule-{i}"
            {backends}
            bind:primaries={draft.rules[i].backend_ids}
            bind:backups={draft.rules[i].backup_backend_ids}
            bind:caps={draft.rules[i].backend_max_active}
          />
        </div>
      </section>
    {/each}
  {:else}
    <section class="subsection">
      <SubsectionHeader title="Backends" description={LINKS_DESCRIPTION} accent="green" />
      <div class="subsection-body">
        <LinkSet
          idPrefix="stream-links"
          {backends}
          bind:primaries={draft.backend_ids}
          bind:backups={draft.backup_backend_ids}
          bind:caps={draft.backend_max_active}
        />
        <p class="hint">
          {#if protocol === 'udp'}
            A backend of a UDP stream serves no route and no TCP stream, and has its
            health check disabled.
          {/if}
          A local backend needs "Allow a local backend" on the Connection tab.
        </p>
      </div>
    </section>
  {/if}
</div>
