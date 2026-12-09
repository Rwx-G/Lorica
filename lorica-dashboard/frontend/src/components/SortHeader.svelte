<script lang="ts" module>
  export type SortDirection = 'asc' | 'desc';
</script>

<script lang="ts">
  interface Props {
    /** The key the page sorts on when this header is picked. */
    column: string;
    label: string;
    sortColumn: string;
    sortDirection: SortDirection;
    onsort: (column: string) => void;
  }

  let { column, label, sortColumn, sortDirection, onsort }: Props = $props();

  const active = $derived(sortColumn === column);
</script>

<!--
  The header stays a column header, so a screen reader still names the
  column of every cell, and announces the order through aria-sort; the
  button inside it is what sorts.
-->
<th aria-sort={active ? (sortDirection === 'asc' ? 'ascending' : 'descending') : undefined}>
  <button type="button" class="sort-button" onclick={() => onsort(column)}>
    {label}<span class="sort-mark" aria-hidden="true">{active ? (sortDirection === 'asc' ? '↑' : '↓') : ''}</span>
  </button>
</th>

<style>
  .sort-button {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    padding: 0;
    border: none;
    background: none;
    color: inherit;
    font: inherit;
    letter-spacing: inherit;
    text-transform: inherit;
    white-space: nowrap;
    cursor: pointer;
  }

  .sort-button:hover {
    color: var(--color-text-heading);
  }

  .sort-button:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: 2px;
    border-radius: var(--radius-sm);
  }
</style>
