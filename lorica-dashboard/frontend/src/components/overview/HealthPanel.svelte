<script lang="ts">
  import { HEALTH_WORDS, type HealthRow } from '../../lib/overview-health';
  import Panel from './Panel.svelte';

  interface Props {
    rows: readonly HealthRow[];
    /** The node that answers, where the rest of the page speaks for others too. */
    scope?: string;
  }

  let { rows, scope }: Props = $props();
</script>

<Panel title="Health now" {scope}>
  <ul>
    {#each rows as row (row.key)}
      <li>
        <a href={row.href}>
          <span class="mark {row.tone}" role="img" aria-label={HEALTH_WORDS[row.tone]}></span>
          <span class="title">{row.title} <small>{row.detail}</small></span>
          <span class="value">{row.value}</span>
        </a>
      </li>
    {/each}
  </ul>
</Panel>

<style>
  ul {
    margin: 6px 0 0;
    padding: 0;
    list-style: none;
  }

  li {
    border-bottom: 1px solid var(--color-border);
  }

  li:last-child {
    border-bottom: 0;
  }

  a {
    display: grid;
    grid-template-columns: 8px minmax(0, 1fr) auto;
    align-items: center;
    gap: 9px;
    padding: 6px 4px;
    border-radius: var(--radius-sm);
    font-size: var(--text-md);
    color: inherit;
  }

  a:hover {
    background: var(--color-bg-hover);
    text-decoration: none;
  }

  a:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: -2px;
  }

  .title {
    font-weight: 500;
    color: var(--color-text-heading);
    overflow-wrap: break-word;
  }

  small {
    margin-left: 4px;
    font-size: var(--text-base);
    font-weight: 400;
    color: var(--color-text-muted);
  }

  .value {
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: var(--color-text-heading);
  }
</style>
