<script lang="ts">
  import { ROUTE_COLUMNS, sortedRoutes, type RouteRow, type RouteSort } from '../../lib/overview-tables';
  import { latencyText, middleText, rateText, shortText, wholeText } from '../../lib/traffic-figures';
  import Panel from './Panel.svelte';

  interface Props {
    rows: readonly RouteRow[];
    /** The period, and the node when one is chosen. */
    scope: string;
    route: string;
    onroute: (id: string) => void;
  }

  let { rows, scope, route, onroute }: Props = $props();

  const SHOWN = 8;

  let sort = $state<RouteSort | null>(null);
  let all = $state(false);

  const sorted = $derived(sortedRoutes(rows, sort));
  const shown = $derived(all ? sorted : sorted.slice(0, SHOWN));
  const busiest = $derived(Math.max(1, ...rows.map((row) => row.requests)));
  const order = $derived(sort !== null ? '' : rows.some((row) => row.below) ? ', below target first' : ', busiest first');

  function cell(row: RouteRow, key: RouteSort): string {
    if (key === 'errorRate') return rateText(row.errorRate);
    if (key === 'p95') return row.p95 === null ? '-' : latencyText(row.p95);
    return key === 'errors' ? wholeText(row.errors) : shortText(row[key]);
  }
</script>

<Panel title="Routes" scope="{scope}{order}" link={{ label: 'Open Routes', href: '#/routes' }}>
  {#if rows.length === 0}
    <p>No route served a request in this time.</p>
  {:else}
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>Route</th>
            {#each ROUTE_COLUMNS as column (column.key)}
              <th class={{ secondary: column.secondary }} aria-sort={sort === column.key ? 'descending' : undefined}>
                <button type="button" onclick={() => (sort = sort === column.key ? null : column.key)}>
                  {column.label}{#if sort === column.key} <span aria-hidden="true">▼</span>{/if}
                </button>
              </th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each shown as row (row.id)}
            <!-- The button of the first cell takes the keyboard; its click
                 bubbles here, and the row only widens the mouse's target. -->
            <tr class={{ selected: route === row.id }} onclick={() => onroute(route === row.id ? '' : row.id)}>
              <td>
                <button type="button" class="name" aria-pressed={route === row.id} title={row.name}>
                  {middleText(row.name)}{#if row.below} <small class="below">below target</small>{/if}
                </button>
              </td>
              {#each ROUTE_COLUMNS as column (column.key)}
                <td class={{ secondary: column.secondary, hot: column.key === 'errorRate' && row.high }}>
                  {#if column.key === 'requests'}
                    <span class="meter" aria-hidden="true"><span style:width="{(row.requests / busiest) * 100}%"></span></span>
                  {/if}
                  {cell(row, column.key)}
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if rows.length > SHOWN}
      <button type="button" class="all" onclick={() => (all = !all)}>{all ? `Show ${SHOWN}` : `Show all ${rows.length}`}</button>
    {/if}
  {/if}
</Panel>

<style>
  p {
    margin: var(--space-3) 0 var(--space-1);
    font-size: var(--text-md);
    color: var(--color-text-muted);
  }

  th button,
  .all {
    border: 0;
    padding: 0;
    background: none;
    font-size: inherit;
    font-weight: inherit;
    color: inherit;
  }

  th button:hover,
  th[aria-sort] button {
    color: var(--color-text-heading);
  }

  th[aria-sort] button {
    font-weight: 600;
  }

  .name .below {
    color: var(--color-red-text);
  }

  .all {
    margin-top: 4px;
    padding: 2px 4px;
    border-radius: var(--radius-sm);
    font-size: var(--text-base);
    color: var(--color-text-muted);
  }

  .all:hover {
    background: var(--color-bg-hover);
    color: var(--color-primary-text);
  }

  button:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
  }
</style>
