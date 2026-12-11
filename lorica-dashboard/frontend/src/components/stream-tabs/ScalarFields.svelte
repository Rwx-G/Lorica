<script lang="ts">
  import type { StreamProtocol } from '../../lib/api';
  import { SCALAR_SPECS, choicesOf, type ScalarField, type StreamDraft } from '../../lib/stream-form';
  import FieldControl from './FieldControl.svelte';

  interface Props {
    draft: StreamDraft;
    /** The fields to show, in rows (`scalarRows`): a row of two sits side by side. */
    rows: ScalarField[][];
    protocol: StreamProtocol;
    creating: boolean;
  }

  let { draft = $bindable(), rows, protocol, creating }: Props = $props();

  /** `protocol` has no server default: a create must name it. */
  const REQUIRED_CHOICES: ReadonlySet<ScalarField> = new Set<ScalarField>(['protocol']);
</script>

{#snippet control(key: ScalarField)}
  <FieldControl
    id="stream-{key}"
    spec={SCALAR_SPECS[key]}
    bind:value={draft.scalars[key]}
    {creating}
    choices={choicesOf(key, protocol)}
    required={REQUIRED_CHOICES.has(key)}
  />
{/snippet}

{#each rows as row (row.join())}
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
