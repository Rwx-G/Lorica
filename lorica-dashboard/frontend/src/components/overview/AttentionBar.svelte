<script lang="ts">
  import { itemsThatFit } from '../../lib/fit-rows';
  import type { AlertAcknowledgement, AttentionLine } from '../../lib/overview';

  interface Props {
    lines: readonly AttentionLine[];
    /** Some figures could not be read, so an empty list is not an all-clear. */
    partial: boolean;
    canAcknowledge: boolean;
    onacknowledge: (covered: AlertAcknowledgement) => void;
  }

  let { lines, partial, canAcknowledge, onacknowledge }: Props = $props();

  const GAP = 8;
  /** Under this width a line of text holds a single item. */
  const NARROW = 620;
  const LINES = { wide: 2, narrow: 4 };

  let expanded = $state(false);
  let width = $state(0);
  let title: HTMLElement | undefined = $state();
  let more: HTMLElement | undefined = $state();
  let items: HTMLElement[] = $state([]);
  let shown = $state(Infinity);

  // Folded items keep their box, out of the flow, so that all of them can be measured.
  $effect(() => {
    const present = items.slice(0, lines.length).filter(Boolean);
    shown = itemsThatFit(
      {
        container: width,
        gap: GAP,
        title: title?.offsetWidth ?? 0,
        items: present.map((item) => item.offsetWidth),
        more: more?.offsetWidth ?? 0,
      },
      width < NARROW ? LINES.narrow : LINES.wide,
    );
  });

  const folded = $derived(Math.max(0, lines.length - shown));
</script>

<section class="attention" aria-label="Needs attention">
  <div class="row" bind:clientWidth={width} style:gap="{GAP}px">
    <h2 bind:this={title}>Needs attention</h2>
    {#if lines.length === 0}
      <span class="clear"><span class="mark" aria-hidden="true"></span>{partial ? 'Nothing to report in the figures that could be read' : 'Nothing to report'}</span>
    {/if}
    {#each lines as line, i (line.kind)}
      <span class="pill {line.level}" class:folded={!expanded && i >= shown} bind:this={items[i]}>
        <a href={line.href} title={line.detail}>{line.text}</a>
        {#if line.acknowledge && canAcknowledge}
          {@const covered = line.acknowledge}
          <button type="button" onclick={() => onacknowledge(covered)}>Acknowledge</button>
        {/if}
      </span>
    {/each}
    <button
      type="button"
      class="more"
      class:folded={folded === 0}
      aria-expanded={expanded}
      bind:this={more}
      onclick={() => (expanded = !expanded)}
    >
      {expanded ? 'Show less' : `+${folded} more`}
    </button>
  </div>
</section>

<style>
  .attention {
    padding: 10px 12px;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-sm);
  }

  .row {
    position: relative;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
  }

  h2 {
    margin: 0 4px 0 0;
    font-size: var(--text-md);
  }

  .clear {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-md);
  }

  .mark {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--color-green);
  }

  .pill {
    max-width: 100%;
    padding: 3px 10px;
    border-left: 3px solid;
    border-radius: var(--radius-sm);
    font-size: var(--text-md);
    overflow-wrap: anywhere;
  }

  .red {
    border-color: var(--color-red);
    background: var(--color-red-subtle);
    color: var(--color-red-text);
  }

  .orange {
    border-color: var(--color-orange);
    background: var(--color-orange-subtle);
    color: var(--color-orange-text);
  }

  .pill a {
    color: inherit;
  }

  .pill button {
    margin-left: 8px;
    border: 1px solid currentColor;
    border-radius: var(--radius-sm);
    padding: 0 7px;
    background: none;
    font-size: var(--text-sm);
    color: inherit;
  }

  .more {
    border: 0;
    border-radius: var(--radius-sm);
    padding: 2px 4px;
    background: none;
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .more:hover {
    background: var(--color-bg-hover);
    color: var(--color-primary-text);
  }

  .folded {
    position: absolute;
    top: 0;
    left: 0;
    visibility: hidden;
  }

  a:focus-visible,
  button:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }
</style>
