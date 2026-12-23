<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    title: string;
    /** What the panel is over: a period, a filter, a node. */
    scope?: string;
    /** The page that says more. */
    link?: { label: string; href: string };
    children: Snippet;
  }

  let { title, scope, link, children }: Props = $props();
</script>

<section class="panel" aria-label={title}>
  <div class="top">
    <h2>{title}{#if scope} <small>{scope}</small>{/if}</h2>
    {#if link}<a class="more" href={link.href}>{link.label}</a>{/if}
  </div>
  {@render children()}
</section>

<style>
  .panel {
    min-width: 0;
    padding: 14px 16px 12px;
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow-sm);
  }

  .top {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
  }

  h2 {
    margin: 0;
    font-size: var(--text-md);
  }

  small {
    margin-left: 7px;
    font-size: var(--text-base);
    font-weight: 400;
    color: var(--color-text-muted);
  }

  .more {
    flex: none;
    padding: 2px 4px;
    border-radius: var(--radius-sm);
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .more:hover {
    background: var(--color-bg-hover);
    color: var(--color-primary-text);
    text-decoration: none;
  }

  .more:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  /* The Nodes and Routes tables, denser than the list pages' and without
     their capitals: the figures are read across, not looked up. */
  .panel :global(.table-scroll) {
    margin-top: 6px;
    overflow-x: auto;
  }

  .panel :global(:is(th, td)) {
    padding: 6px 8px;
    border-bottom: 1px solid var(--color-border);
    font-size: var(--text-md);
    font-variant-numeric: tabular-nums;
    text-align: right;
    white-space: nowrap;
  }

  .panel :global(th) {
    font-size: var(--text-base);
    font-weight: 500;
    letter-spacing: normal;
    text-transform: none;
  }

  .panel :global(:is(th, td):first-child) {
    padding-left: 0;
    text-align: left;
  }

  .panel :global(:is(th, td).left) {
    text-align: left;
  }

  .panel :global(tbody tr) {
    cursor: pointer;
  }

  .panel :global(tbody tr.removed) {
    cursor: default;
  }

  .panel :global(tbody tr:last-child td) {
    border-bottom: 0;
  }

  .panel :global(tr.selected td) {
    background: var(--color-primary-subtle);
  }

  .panel :global(.name) {
    display: block;
    max-width: 270px;
    overflow: hidden;
    border: 0;
    padding: 0;
    background: none;
    font-size: inherit;
    font-weight: 500;
    color: var(--color-text-heading);
    text-align: left;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .panel :global(.name small) {
    margin-left: 4px;
    font-size: var(--text-sm);
    font-weight: 400;
    color: var(--color-text-muted);
  }

  .panel :global(.name:focus-visible) {
    outline: 2px solid var(--color-primary);
    outline-offset: -2px;
  }

  .panel :global(.meter) {
    display: inline-block;
    width: 64px;
    height: 6px;
    margin-right: 8px;
    overflow: hidden;
    border-radius: 3px;
    background: var(--color-bg-input);
    vertical-align: middle;
  }

  .panel :global(.meter span) {
    display: block;
    height: 100%;
    border-radius: 3px;
    background: var(--chart-requests);
  }

  .panel :global(.hot) {
    font-weight: 600;
    color: var(--color-red-text);
  }

  /* State marks differ by shape as well as by colour. */
  .panel :global(.mark) {
    display: inline-block;
    flex: none;
    width: 8px;
    height: 8px;
    margin-right: 6px;
    border-radius: 50%;
    background: var(--color-text-muted);
  }

  .panel :global(.mark.ok) {
    background: var(--color-green);
  }

  .panel :global(.mark.warn) {
    border-radius: 2px;
    background: var(--color-orange);
  }

  .panel :global(.mark.bad) {
    border-radius: 0;
    background: var(--color-red);
    transform: rotate(45deg);
  }

  @container overview (max-width: 620px) {
    .panel :global(:is(.secondary, .meter)) {
      display: none;
    }
  }
</style>
