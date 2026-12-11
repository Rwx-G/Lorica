<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { GEOIP_MODE_LABELS } from '../../lib/proxy-wording';
  import { scalarsOn, type StreamDraft, type StreamField } from '../../lib/stream-form';
  import CountryPicker from '../CountryPicker.svelte';
  import ScalarFields from './ScalarFields.svelte';

  interface Props {
    draft: StreamDraft;
    fields: ReadonlySet<StreamField>;
    protocol: StreamProtocol;
    creating: boolean;
  }

  let { draft = $bindable(), fields, protocol, creating }: Props = $props();

  const KEYS = scalarsOn('protection');
</script>

<div class="tab-content">
  <p class="hint">
    Judged before any byte is forwarded (TCP) or before a session is created
    (UDP), after the node's global connection filter and IP blocklist.
  </p>
  <ScalarFields bind:draft keys={KEYS} {fields} {protocol} {creating} />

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
</div>
