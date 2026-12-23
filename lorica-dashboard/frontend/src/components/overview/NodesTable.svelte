<script lang="ts">
  import { loadText, type NodeRow } from '../../lib/overview-tables';
  import { latencyText, rateText, shortText } from '../../lib/traffic-figures';
  import { sinceText } from '../../lib/traffic-periods';
  import Panel from './Panel.svelte';

  interface Props {
    rows: readonly NodeRow[];
    /** The period and the filter the figures are over. */
    scope: string;
    now: number;
    node: string;
    onnode: (id: string) => void;
  }

  let { rows, scope, now, node, onnode }: Props = $props();
</script>

<Panel title="Nodes" {scope} link={{ label: 'Open Cluster', href: '#/cluster' }}>
  <div class="table-scroll">
    <table>
      <thead>
        <tr>
          <th>Node</th>
          <th class="left">State</th>
          <th>Requests</th>
          <th>5xx rate</th>
          <th class="secondary">p95</th>
          <th class="secondary">CPU, memory, disk</th>
          <th class="secondary">Data up to</th>
        </tr>
      </thead>
      <tbody>
        {#each rows as row (row.id)}
          <!-- The button of the first cell takes the keyboard; its click
               bubbles here, and the row only widens the mouse's target. -->
          <tr class={{ selected: node === row.id, removed: row.removed }} onclick={() => { if (!row.removed) onnode(node === row.id ? '' : row.id); }}>
            <td>
              {#if row.removed}
                <span class="name" title="{row.id} left the cluster; it recorded part of this time">{row.name}</span>
              {:else}
                <button
                  type="button"
                  class="name"
                  aria-pressed={node === row.id}
                  title={node === row.id ? 'Show every node again' : `Show only ${row.name}`}
                >{row.name} <small>{row.role}</small></button>
              {/if}
            </td>
            <td class="left"><span class="mark {row.tone}" aria-hidden="true"></span>{row.state}</td>
            <td><span class="meter" aria-hidden="true"><span style:width="{row.share * 100}%"></span></span>{shortText(row.requests)}</td>
            <td class={{ hot: row.high }}>{rateText(row.errorRate)}</td>
            <td class="secondary">{row.p95 === null ? '-' : latencyText(row.p95)}</td>
            <td class="secondary">{loadText(row.load)}</td>
            <td class="secondary">{row.dataUntil === null ? 'none yet' : sinceText(row.dataUntil, now)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</Panel>
