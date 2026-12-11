<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { GEOIP_MODE_LABELS } from '../../lib/proxy-wording';
  import { scalarRows, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import CountryPicker from '../CountryPicker.svelte';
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
  <p class="hint">
    Judged before any byte is forwarded (TCP) or before a session is created
    (UDP), after the node's global connection filter and IP blocklist.
  </p>
  <ScalarSection
    title="Access"
    description="The sources and countries the stream admits."
    accent="purple"
    bind:draft
    rows={scalarRows('protection', 'access', fields, creating)}
    {protocol}
    {creating}
  >
    <div class="form-group">
      <label for="stream-geoip-mode">Country filter (GeoIP)</label>
      <select id="stream-geoip-mode" bind:value={draft.geoipMode}>
        <option value="">None</option>
        {#each Object.entries(GEOIP_MODE_LABELS) as [mode, label] (mode)}
          <option value={mode}>{label}</option>
        {/each}
      </select>
      <span class="hint">A client whose country is unknown passes either way: this is not an address allowlist.</span>
    </div>
    {#if draft.geoipMode !== ''}
      <CountryPicker bind:value={draft.geoipCountries} label="Countries" />
    {/if}
  </ScalarSection>
  <ScalarSection
    title="Admission"
    description="How many connections a source may hold or wait with, and how fast new ones may open."
    accent="orange"
    bind:draft
    rows={scalarRows('protection', 'admission', fields, creating)}
    {protocol}
    {creating}
  />
</div>
