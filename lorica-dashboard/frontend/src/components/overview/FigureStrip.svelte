<script lang="ts" module>
  export interface Figure {
    label: string;
    value: string;
    detail?: string;
    href: string;
    /** What the figure counts, for its tooltip. */
    title?: string;
    /** Starts another scope than the figures before it: a rule sets it apart. */
    apart?: boolean;
  }
</script>

<script lang="ts">
  interface Props {
    label: string;
    figures: readonly Figure[];
    /** Whose figures these are, where the page also shows others'. */
    caption?: string;
  }

  let { label, figures, caption }: Props = $props();
</script>

<section aria-label={label}>
  <div class="strip" style:--columns={figures.length}>
    {#each figures as figure (figure.label)}
      <a href={figure.href} title={figure.title} class:apart={figure.apart}>
        <span class="label">{figure.label}</span>
        <span class="value">{figure.value}</span>
        <span class="detail">{figure.detail ?? ''}</span>
      </a>
    {/each}
  </div>
  {#if caption}<p>{caption}</p>{/if}
</section>

<style>
  .strip {
    display: grid;
    grid-template-columns: repeat(var(--columns), minmax(0, 1fr));
    overflow: hidden;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-sm);
  }

  a {
    display: flex;
    flex-direction: column;
    min-width: 0;
    padding: 11px 16px;
    border-left: 1px solid var(--color-border);
    color: inherit;
  }

  a:first-child {
    border-left: 0;
  }

  a:hover {
    background: var(--color-bg-hover);
    text-decoration: none;
  }

  a:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: -2px;
  }

  .apart {
    border-left: 3px double var(--chart-axis);
  }

  .label {
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .value {
    font-size: 1.2rem;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--color-text-heading);
  }

  .detail {
    min-height: 1.5em;
    font-size: var(--text-sm);
    color: var(--color-text-muted);
    overflow-wrap: break-word;
  }

  p {
    margin: var(--space-1) 0 0;
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }

  @container overview (max-width: 860px) {
    .strip {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    a:nth-child(odd) {
      border-left: 0;
    }

    a:nth-child(even) {
      border-left: 1px solid var(--color-border);
    }

    a:nth-child(n + 3) {
      border-top: 1px solid var(--color-border);
    }
  }
</style>
