<script lang="ts">
  import type { ComponentProps, Snippet } from 'svelte';
  import type { StreamProtocol } from '../../lib/api';
  import type { ScalarField, StreamDraft } from '../../lib/stream-form';
  import SubsectionHeader from '../SubsectionHeader.svelte';
  import ScalarFields from './ScalarFields.svelte';

  /**
   * One titled section of a stream tab: its scalar fields, then the
   * controls the tab builds by hand. Drawn only when it holds something,
   * so a shape that takes none of its fields does not show an empty card.
   */
  interface Props {
    title: string;
    description: string;
    accent: ComponentProps<typeof SubsectionHeader>['accent'];
    draft: StreamDraft;
    rows: ScalarField[][];
    protocol: StreamProtocol;
    creating: boolean;
    children?: Snippet;
  }

  let { title, description, accent, draft = $bindable(), rows, protocol, creating, children }: Props = $props();
</script>

{#if rows.length > 0 || children}
  <section class="subsection">
    <SubsectionHeader {title} {description} {accent} />
    <div class="subsection-body">
      <ScalarFields bind:draft {rows} {protocol} {creating} />
      {@render children?.()}
    </div>
  </section>
{/if}
