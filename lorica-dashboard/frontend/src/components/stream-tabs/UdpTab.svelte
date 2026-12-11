<script lang="ts">
  import { UDP_SPECS, pairRows, type StreamDraft, type UdpField } from '../../lib/stream-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import FieldControl from './FieldControl.svelte';

  interface Props {
    draft: StreamDraft;
    creating: boolean;
  }

  let { draft = $bindable(), creating }: Props = $props();

  /** The bounds `unbounded_responses` suspends: they keep their values and apply again once it is cleared. */
  const RESPONSE_BOUNDS: ReadonlySet<UdpField> = new Set<UdpField>(['responses_per_request', 'response_bytes_ratio']);

  const SESSION = pairRows<UdpField>(['max_sessions', 'source_session_cap', 'requests_per_session'], UDP_SPECS);
  const RESPONSES = pairRows<UdpField>(['unbounded_responses', 'responses_per_request', 'response_bytes_ratio'], UDP_SPECS);
  const SOURCES = pairRows<UdpField>(['source_datagram_rate', 'source_byte_rate', 'max_datagram_bytes'], UDP_SPECS);

  const unbounded = $derived(draft.udp.unbounded_responses === true);
</script>

{#snippet control(key: UdpField)}
  <FieldControl
    id="stream-udp-{key}"
    spec={UDP_SPECS[key]}
    bind:value={draft.udp[key]}
    {creating}
    disabled={(key === 'requests_per_session' && draft.udpRequestsUnbounded) || (unbounded && RESPONSE_BOUNDS.has(key))}
  />
  {#if key === 'requests_per_session'}
    <label class="checkbox-item no-bound">
      <input type="checkbox" bind:checked={draft.udpRequestsUnbounded} />
      No bound on requests per session
    </label>
  {/if}
{/snippet}

{#snippet rows(list: UdpField[][])}
  {#each list as row (row.join())}
    {#if row.length > 1}
      <div class="form-row">
        {#each row as key (key)}
          {@render control(key)}
        {/each}
      </div>
    {:else}
      {@render control(row[0])}
    {/if}
  {/each}
{/snippet}

<div class="tab-content">
  <section class="subsection">
    <SubsectionHeader title="Sessions" description="How many sessions the stream holds, and how many requests one carries." accent="blue" />
    <div class="subsection-body">{@render rows(SESSION)}</div>
  </section>

  <section class="subsection">
    <SubsectionHeader title="Responses" description="How much a backend may send back for each request, the bound against reflection." accent="orange" />
    <div class="subsection-body">
      {@render rows(RESPONSES)}
      {#if unbounded}
        <p class="hint">The two response bounds keep their values and apply again once unbounded responses is cleared.</p>
      {/if}
    </div>
  </section>

  <section class="subsection">
    <SubsectionHeader title="Per source" description="How fast one source may send, and the largest datagram taken." accent="purple" />
    <div class="subsection-body">{@render rows(SOURCES)}</div>
  </section>
</div>

<style>
  .no-bound {
    margin: calc(-1 * var(--space-2)) 0 var(--space-4);
  }
</style>
