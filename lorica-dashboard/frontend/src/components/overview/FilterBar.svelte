<script lang="ts">
  import { middleText } from '../../lib/traffic-figures';
  import { RANGE_KEYS, type RangeKey } from '../../lib/traffic-periods';

  interface RouteOption {
    id: string;
    name: string;
  }

  interface Props {
    /** The nodes to choose from; empty where there is one node, which hides the choice. */
    nodes: { id: string; name: string }[];
    node: string;
    range: RangeKey;
    routes: readonly RouteOption[];
    route: string;
    routeName: string;
    /** The pages about the chosen route. */
    routeLinks: { label: string; href: string }[];
    /** The stretch of time zoomed into, or none. */
    zoom: string | null;
    compare: boolean;
    versus: string;
    /** The period shown, in words, when no zoom already says it. */
    span: string;
    onnode: (id: string) => void;
    onrange: (range: RangeKey) => void;
    onroute: (id: string) => void;
    onunzoom: () => void;
    oncompare: (compare: boolean) => void;
  }

  let {
    nodes,
    node,
    range,
    routes,
    route,
    routeName,
    routeLinks,
    zoom,
    compare,
    versus,
    span,
    onnode,
    onrange,
    onroute,
    onunzoom,
    oncompare,
  }: Props = $props();

  const listId = $props.id();

  /** Picks as soon as the text names a route, as choosing from the list does. */
  function searchRoute(event: Event & { currentTarget: HTMLInputElement }) {
    const text = event.currentTarget.value.trim();
    if (text === '') {
      if (route !== '') onroute('');
      return;
    }
    const named = routes.find((option) => option.name === text);
    if (named && named.id !== route) onroute(named.id);
  }
</script>

{#snippet chip(text: string, title: string, remove: () => void, links: { label: string; href: string }[])}
  <span class="chip">
    <b {title}>{text}</b>
    {#each links as link (link.label)}<a href={link.href}>{link.label}</a>{/each}
    <button type="button" aria-label="Remove {title}" onclick={remove}>×</button>
  </span>
{/snippet}

<div class="filters" role="group" aria-label="Filters">
  {#if nodes.length > 0}
    <select aria-label="Node" value={node} onchange={(e) => onnode(e.currentTarget.value)}>
      <option value="">All nodes ({nodes.length})</option>
      {#each nodes as option (option.id)}
        <option value={option.id}>{option.name}</option>
      {/each}
    </select>
  {/if}
  <div class="ranges" role="group" aria-label="Time range">
    {#each RANGE_KEYS as key (key)}
      <button type="button" aria-pressed={zoom === null && key === range} onclick={() => onrange(key)}>{key}</button>
    {/each}
  </div>
  <input
    type="search"
    list={listId}
    placeholder="All routes"
    aria-label="Route"
    autocomplete="off"
    value={route === '' ? '' : routeName}
    oninput={searchRoute}
    onchange={(e) => (e.currentTarget.value = route === '' ? '' : routeName)}
  />
  <datalist id={listId}>
    {#each routes as option (option.id)}<option value={option.name}></option>{/each}
  </datalist>
  {#if zoom !== null}{@render chip(zoom, zoom, onunzoom, [])}{/if}
  {#if node !== ''}
    {@const name = nodes.find((option) => option.id === node)?.name ?? node}
    {@render chip(name, name, () => onnode(''), [])}
  {/if}
  {#if route !== ''}{@render chip(middleText(routeName), routeName, () => onroute(''), routeLinks)}{/if}
  <label class="compare">
    <input type="checkbox" checked={compare} onchange={(e) => oncompare(e.currentTarget.checked)} />
    Compare with {versus}
  </label>
  {#if zoom === null}<span class="span">{span}</span>{/if}
</div>

<style>
  .filters {
    position: sticky;
    top: 0;
    z-index: 10;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px 14px;
    margin: 10px -4px 4px;
    padding: 8px 4px;
    background: var(--color-bg);
    font-size: var(--text-md);
  }

  select,
  input[type='search'] {
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    padding: 6px 10px;
    background: var(--color-bg-card);
    color: var(--color-text);
  }

  select {
    max-width: 240px;
  }

  input[type='search'] {
    width: 190px;
  }

  input::placeholder {
    color: var(--color-text-muted);
    opacity: 1;
  }

  .ranges {
    display: inline-flex;
    padding: 2px;
    border: 1px solid var(--color-border);
    border-radius: var(--radius-md);
    background: var(--color-bg-card);
  }

  .ranges button {
    border: 0;
    border-radius: var(--radius-sm);
    padding: 5px 12px;
    background: none;
    font-weight: 500;
    color: var(--color-text-muted);
  }

  .ranges button:hover {
    background: var(--color-bg-hover);
  }

  .ranges button[aria-pressed='true'] {
    background: var(--color-primary-subtle);
    font-weight: 600;
    color: var(--color-primary-text);
  }

  .chip {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 10px;
    max-width: 100%;
    padding: 4px 6px 4px 10px;
    border-radius: var(--radius-md);
    background: var(--color-primary-subtle);
    color: var(--color-primary-text);
  }

  .chip b {
    font-weight: 600;
    overflow-wrap: anywhere;
  }

  .chip a {
    color: inherit;
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .chip button {
    border: 0;
    border-radius: var(--radius-sm);
    padding: 2px 5px;
    background: none;
    font-size: 1rem;
    line-height: 1;
    color: inherit;
  }

  .chip button:hover {
    background: var(--color-bg-hover);
  }

  .compare {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
  }

  .compare input {
    accent-color: var(--color-primary);
  }

  .span {
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  :is(select, input, button, a):focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }

  @container overview (max-width: 620px) {
    .filters {
      gap: 8px;
    }

    .ranges button {
      padding: 6px 10px;
    }

    .chip a {
      padding: 4px 0;
    }
  }

  /* One control a line: kept on screen, it would cover the charts. */
  @container overview (max-width: 400px) {
    .filters {
      position: static;
    }

    .ranges button {
      padding: 6px 8px;
    }
  }
</style>
